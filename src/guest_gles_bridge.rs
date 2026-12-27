//! Bounded, guest-memory-backed EGL 1.5 / GLES 3.0 state, software rasterizer,
//! `ANativeWindow` surface/input lifecycle, and optional runtime-loaded Windows
//! host ANGLE (D3D11) backend.
//!
//! Reads GLSL ES 3.00 shader sources, vertex/index buffers, uniforms, and RGBA8
//! textures directly from `GuestMemory`, executes deterministic software
//! rasterization (or hardware ANGLE D3D11 when explicitly enabled and present on
//! the host), and writes verified RGBA8 framebuffers back into `GuestMemory`.
//!
//! Note: Synthetic shader tests exercise the GLES/ANGLE data contract and pixel
//! readback pipeline only; they do not establish Android SurfaceFlinger, Window,
//! Chrome, or Roblox compatibility.

use crate::guest_mem::{GuestMemory, MemError};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::path::Path;

pub const MAX_SURFACE_DIM: u32 = 512;
pub const MAX_SHADER_SOURCE_BYTES: usize = 16_384;
pub const MAX_BUFFER_BYTES: usize = 1024 * 1024;
pub const MAX_SHADERS: usize = 128;
pub const MAX_PROGRAMS: usize = 64;
pub const MAX_BUFFERS: usize = 128;
pub const MAX_TEXTURES: usize = 64;
pub const MAX_FRAMEBUFFERS: usize = 32;
pub const MAX_RENDERBUFFERS: usize = 32;
pub const MAX_VERTEX_ATTRIBS: usize = 8;
pub const MAX_TEXTURE_UNITS: usize = 8;
pub const MAX_UNIFORM_BUFFER_BINDINGS: usize = 8;
pub const MAX_SYNCS: usize = 64;
pub const MAX_SAMPLERS: usize = 64;
pub const MAX_INPUT_QUEUE_LEN: usize = 256;

pub const GL_EXTENSIONS: u32 = 0x1F03;
pub const GL_TEXTURE_MAG_FILTER: u32 = 0x2800;
pub const GL_TEXTURE_MIN_FILTER: u32 = 0x2801;
pub const GL_TEXTURE_WRAP_S: u32 = 0x2802;
pub const GL_TEXTURE_WRAP_T: u32 = 0x2803;
pub const GL_TEXTURE_MIN_LOD: u32 = 0x813A;
pub const GL_TEXTURE_MAX_LOD: u32 = 0x813B;
const DEFAULT_TEXTURE_LOD_BOUNDS: [f32; 2] = [-1000.0, 1000.0];
pub const GL_PACK_ALIGNMENT: u32 = 0x0D05;
pub const GL_UNPACK_ALIGNMENT: u32 = 0x0CF5;

pub const GL_NO_ERROR: u32 = 0;
pub const GL_INVALID_ENUM: u32 = 0x0500;
pub const GL_INVALID_VALUE: u32 = 0x0501;
pub const GL_INVALID_OPERATION: u32 = 0x0502;
pub const GL_OUT_OF_MEMORY: u32 = 0x0505;
pub const GL_INVALID_FRAMEBUFFER_OPERATION: u32 = 0x0506;
pub const GL_INVALID_INDEX: u32 = u32::MAX;
pub const GL_NONE: u32 = 0;
pub const GL_BACK: u32 = 0x0405;
pub const GL_COLOR: u32 = 0x1800;
pub const GL_DEPTH: u32 = 0x1801;
pub const GL_COLOR_ATTACHMENT0: u32 = 0x8CE0;
pub const GL_SYNC_FLUSH_COMMANDS_BIT: u32 = 0x0000_0001;
pub const GL_SYNC_GPU_COMMANDS_COMPLETE: u32 = 0x9117;

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntAttribType {
    Int = 0x1404,
    UnsignedInt = 0x1405,
}

impl IntAttribType {
    pub const fn to_gl(self) -> u32 {
        self as u32
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncStatus {
    AlreadySignaled = 0x911A,
    TimeoutExpired = 0x911B,
    ConditionSatisfied = 0x911C,
    WaitFailed = 0x911D,
}

impl SyncStatus {
    pub fn from_gl(v: u32) -> Self {
        match v {
            0x911A => Self::AlreadySignaled,
            0x911B => Self::TimeoutExpired,
            0x911C => Self::ConditionSatisfied,
            _ => Self::WaitFailed,
        }
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextureStorageFormat {
    Rgba8 = 0x8058,
    R8 = 0x8229,
    Rg8 = 0x822B,
    DepthComponent24 = 0x81A6,
}

impl TextureStorageFormat {
    pub const fn to_gl(self) -> u32 {
        self as u32
    }

    pub const fn is_depth(self) -> bool {
        matches!(self, Self::DepthComponent24)
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenderbufferFormat {
    DepthComponent16 = 0x81A5,
    DepthComponent24 = 0x81A6,
    Depth24Stencil8 = 0x88F0,
    Rgba8 = 0x8058,
}

impl RenderbufferFormat {
    pub const fn to_gl(self) -> u32 {
        self as u32
    }

    pub const fn is_color(self) -> bool {
        matches!(self, Self::Rgba8)
    }

    pub const fn is_depth(self) -> bool {
        matches!(
            self,
            Self::DepthComponent16 | Self::DepthComponent24 | Self::Depth24Stencil8
        )
    }

    pub const fn is_depth_stencil(self) -> bool {
        matches!(self, Self::Depth24Stencil8)
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramebufferAttachment {
    Color0 = 0x8CE0,
    Depth = 0x8D00,
    DepthStencil = 0x821A,
}

impl FramebufferAttachment {
    pub const fn to_gl(self) -> u32 {
        self as u32
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramebufferTarget {
    Both = 0x8D40,
    Read = 0x8CA8,
    Draw = 0x8CA9,
}

impl FramebufferTarget {
    pub const fn to_gl(self) -> u32 {
        self as u32
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramebufferStatus {
    Complete = 0x8CD5,
    IncompleteAttachment = 0x8CD6,
    IncompleteMissingAttachment = 0x8CD7,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShaderKind {
    Vertex,
    Fragment,
}

impl ShaderKind {
    pub const fn to_gl(self) -> u32 {
        match self {
            Self::Vertex => 0x8B31,   // GL_VERTEX_SHADER
            Self::Fragment => 0x8B30, // GL_FRAGMENT_SHADER
        }
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrawMode {
    Points = 0x0000,
    Lines = 0x0001,
    LineStrip = 0x0003,
    Triangles = 0x0004,
    TriangleStrip = 0x0005,
    TriangleFan = 0x0006,
}

impl DrawMode {
    pub fn from_gl(mode: u32) -> Result<Self, GlesError> {
        match mode {
            0x0000 => Ok(Self::Points),
            0x0001 => Ok(Self::Lines),
            0x0003 => Ok(Self::LineStrip),
            0x0004 => Ok(Self::Triangles),
            0x0005 => Ok(Self::TriangleStrip),
            0x0006 => Ok(Self::TriangleFan),
            other => Err(GlesError::UnsupportedDrawMode(other)),
        }
    }

    pub const fn to_gl(self) -> u32 {
        self as u32
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BufferTarget {
    ArrayBuffer = 0x8892,
    ElementArrayBuffer = 0x8893,
    PixelPackBuffer = 0x88EB,
    PixelUnpackBuffer = 0x88EC,
    UniformBuffer = 0x8A11,
    CopyReadBuffer = 0x8F36,
    CopyWriteBuffer = 0x8F37,
}

impl BufferTarget {
    pub fn from_gl(target: u32) -> Result<Self, GlesError> {
        match target {
            0x8892 => Ok(Self::ArrayBuffer),
            0x8893 => Ok(Self::ElementArrayBuffer),
            0x88EB => Ok(Self::PixelPackBuffer),
            0x88EC => Ok(Self::PixelUnpackBuffer),
            0x8A11 => Ok(Self::UniformBuffer),
            0x8F36 => Ok(Self::CopyReadBuffer),
            0x8F37 => Ok(Self::CopyWriteBuffer),
            _ => Err(GlesError::InvalidAttribSpec("unsupported buffer target")),
        }
    }

    pub const fn to_gl(self) -> u32 {
        self as u32
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexType {
    UnsignedByte = 0x1401,
    UnsignedShort = 0x1403,
    UnsignedInt = 0x1405,
}

impl IndexType {
    pub const fn byte_size(self) -> usize {
        match self {
            Self::UnsignedByte => 1,
            Self::UnsignedShort => 2,
            Self::UnsignedInt => 4,
        }
    }

    pub const fn to_gl(self) -> u32 {
        self as u32
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextureFilter {
    Nearest = 0x2600,
    Linear = 0x2601,
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextureWrap {
    Repeat = 0x2901,
    ClampToEdge = 0x812F,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextureParams {
    pub min_filter: TextureFilter,
    pub mag_filter: TextureFilter,
    pub wrap_s: TextureWrap,
    pub wrap_t: TextureWrap,
}

impl Default for TextureParams {
    fn default() -> Self {
        Self {
            min_filter: TextureFilter::Nearest,
            mag_filter: TextureFilter::Nearest,
            wrap_s: TextureWrap::ClampToEdge,
            wrap_t: TextureWrap::ClampToEdge,
        }
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CullMode {
    Front = 0x0404,
    Back = 0x0405,
    FrontAndBack = 0x0408,
}

impl CullMode {
    pub const fn to_gl(self) -> u32 {
        self as u32
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrontFace {
    Cw = 0x0900,
    Ccw = 0x0901,
}

impl FrontFace {
    pub const fn to_gl(self) -> u32 {
        self as u32
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlendFactor {
    Zero,
    One,
    SrcAlpha,
    OneMinusSrcAlpha,
    DstAlpha,
    OneMinusDstAlpha,
}

impl BlendFactor {
    pub const fn to_gl(self) -> u32 {
        match self {
            Self::Zero => 0,
            Self::One => 1,
            Self::SrcAlpha => 0x0302,
            Self::OneMinusSrcAlpha => 0x0303,
            Self::DstAlpha => 0x0304,
            Self::OneMinusDstAlpha => 0x0305,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DepthFunc {
    Never,
    Less,
    Equal,
    LessOrEqual,
    Greater,
    Always,
}

impl DepthFunc {
    pub const fn to_gl(self) -> u32 {
        match self {
            Self::Never => 0x0200,
            Self::Less => 0x0201,
            Self::Equal => 0x0202,
            Self::LessOrEqual => 0x0203,
            Self::Greater => 0x0204,
            Self::Always => 0x0207,
        }
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StencilFunc {
    Never = 0x0200,
    Less = 0x0201,
    Equal = 0x0202,
    LessOrEqual = 0x0203,
    Greater = 0x0204,
    NotEqual = 0x0205,
    GreaterOrEqual = 0x0206,
    Always = 0x0207,
}

impl StencilFunc {
    pub const fn to_gl(self) -> u32 {
        self as u32
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StencilOp {
    Zero = 0,
    Keep = 0x1E00,
    Replace = 0x1E01,
    Incr = 0x1E02,
    Decr = 0x1E03,
    Invert = 0x150A,
    IncrWrap = 0x8507,
    DecrWrap = 0x8508,
}

impl StencilOp {
    pub const fn to_gl(self) -> u32 {
        self as u32
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlesCap {
    MaxTextureSize = 0x0D33,
    NumExtensions = 0x821D,
    MaxVertexAttribs = 0x8869,
    MaxUniformBufferBindings = 0x8A2F,
    UniformBufferOffsetAlignment = 0x8A34,
}

impl GlesCap {
    pub const fn to_gl(self) -> u32 {
        self as u32
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlesStringName {
    Vendor = 0x1F00,
    Renderer = 0x1F01,
    Version = 0x1F02,
    ShadingLanguageVersion = 0x8B8C,
}

impl GlesStringName {
    pub const fn to_gl(self) -> u32 {
        self as u32
    }
}

/// Typed GLES 3.0 command packet for trap-thunk dispatch into `GuestGlesContext`.
#[derive(Debug, Clone, PartialEq)]
pub enum GlesCommand {
    CreateSurface {
        width: u32,
        height: u32,
    },
    Viewport {
        x: u32,
        y: u32,
        width: u32,
        height: u32,
    },
    Scissor {
        x: u32,
        y: u32,
        width: u32,
        height: u32,
    },
    SetScissorTest(bool),
    SetBlendEnabled(bool),
    SetBlendFunc {
        src: BlendFactor,
        dst: BlendFactor,
    },
    SetBlendFuncSeparate {
        src_rgb: BlendFactor,
        dst_rgb: BlendFactor,
        src_alpha: BlendFactor,
        dst_alpha: BlendFactor,
    },
    SetCullFaceEnabled(bool),
    CullFace(CullMode),
    FrontFace(FrontFace),
    VertexAttribDivisor {
        location: u32,
        divisor: u32,
    },
    DrawArraysInstanced {
        mode: DrawMode,
        first: u32,
        count: u32,
        instance_count: u32,
    },
    DrawElementsInstanced {
        mode: DrawMode,
        count: u32,
        index_type: IndexType,
        byte_offset: usize,
        instance_count: u32,
    },
    EglSwapInterval(i32),
    SetDepthTest(bool),
    SetDepthMask(bool),
    SetDepthFunc(DepthFunc),
    SetStencilTest(bool),
    StencilFunc {
        func: StencilFunc,
        reference: i32,
        mask: u32,
    },
    StencilOp {
        sfail: StencilOp,
        dpfail: StencilOp,
        dppass: StencilOp,
    },
    StencilMask(u32),
    SetColorMask {
        r: bool,
        g: bool,
        b: bool,
        a: bool,
    },
    ClearColor {
        r: f32,
        g: f32,
        b: f32,
        a: f32,
    },
    ClearDepth(f32),
    ClearStencil(i32),
    Clear {
        color: bool,
        depth: bool,
        stencil: bool,
    },
    CompileShader {
        kind: ShaderKind,
        source_addr: u64,
        source_len: usize,
    },
    DeleteShader(u32),
    CreateProgram {
        vs: u32,
        fs: u32,
    },
    UseProgram(u32),
    DeleteProgram(u32),
    UploadBuffer {
        target: BufferTarget,
        addr: u64,
        byte_len: usize,
        stride_bytes: usize,
    },
    UploadIndexBuffer {
        addr: u64,
        byte_len: usize,
        index_type: IndexType,
    },
    BindBuffer {
        target: BufferTarget,
        buffer: Option<u32>,
    },
    DeleteBuffer(u32),
    VertexAttribPointer {
        location: u32,
        size: u8,
        stride: usize,
        offset: usize,
    },
    EnableVertexAttribArray {
        location: u32,
        enabled: bool,
    },
    PixelStoreUnpackAlignment(u32),
    UploadTextureRgba8 {
        addr: u64,
        width: u32,
        height: u32,
    },
    ReplaceTextureBaseRgba8 {
        texture: u32,
        addr: u64,
        width: u32,
        height: u32,
    },
    UploadTextureRgb8 {
        addr: u64,
        width: u32,
        height: u32,
    },
    UploadTextureR8 {
        addr: u64,
        width: u32,
        height: u32,
    },
    UploadTextureRg8 {
        addr: u64,
        width: u32,
        height: u32,
    },
    BufferSubData {
        target: BufferTarget,
        offset: usize,
        addr: u64,
        byte_len: usize,
    },
    GenerateMipmap(u32),
    BindFramebufferTarget {
        target: FramebufferTarget,
        framebuffer: Option<u32>,
    },
    BlitFramebuffer {
        src_x0: u32,
        src_y0: u32,
        src_x1: u32,
        src_y1: u32,
        dst_x0: u32,
        dst_y0: u32,
        dst_x1: u32,
        dst_y1: u32,
        filter: TextureFilter,
    },
    DepthRangeF {
        near: f32,
        far: f32,
    },
    PolygonOffset {
        factor: f32,
        units: f32,
    },
    SetPolygonOffsetFill(bool),
    UploadDepthTexture {
        width: u32,
        height: u32,
        depth24: bool,
    },
    FramebufferTexture2dAttachment {
        attachment: FramebufferAttachment,
        texture: Option<u32>,
    },
    TexSubImage2dRgba8 {
        texture: u32,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
        addr: u64,
    },
    SetTextureParams {
        texture: u32,
        params: TextureParams,
    },
    SetActiveTexture(u32),
    BindTexture(Option<u32>),
    DeleteTexture(u32),
    SetUniform1i {
        name: String,
        value: i32,
    },
    SetUniform1f {
        name: String,
        value: f32,
    },
    SetUniform2f {
        name: String,
        value: [f32; 2],
    },
    SetUniform3f {
        name: String,
        value: [f32; 3],
    },
    SetUniform4f {
        name: String,
        value: [f32; 4],
    },
    SetUniformMat3fv {
        name: String,
        value: [f32; 9],
    },
    SetUniformMat4fv {
        name: String,
        value: [f32; 16],
    },
    CreateFramebuffer,
    BindFramebuffer(Option<u32>),
    DeleteFramebuffer(u32),
    FramebufferTexture2d(Option<u32>),
    CreateRenderbuffer,
    BindRenderbuffer(Option<u32>),
    DeleteRenderbuffer(u32),
    RenderbufferStorage {
        format: RenderbufferFormat,
        width: u32,
        height: u32,
    },
    FramebufferRenderbuffer {
        attachment: FramebufferAttachment,
        renderbuffer: Option<u32>,
    },
    CheckFramebufferStatus,
    DrawArrays {
        mode: DrawMode,
        first: u32,
        count: u32,
    },
    DrawElements {
        mode: DrawMode,
        count: u32,
        index_type: IndexType,
        byte_offset: usize,
    },
    ReadPixelsRgba8 {
        dst_addr: u64,
        width: u32,
        height: u32,
    },
    BindBufferBase {
        target: BufferTarget,
        index: u32,
        buffer: Option<u32>,
    },
    BindBufferRange {
        target: BufferTarget,
        index: u32,
        buffer: Option<u32>,
        offset: usize,
        size: usize,
    },
    GetUniformBlockIndex {
        program: u32,
        name: String,
    },
    UniformBlockBinding {
        program: u32,
        block_index: u32,
        binding: u32,
    },
    GetError,
    GetIntegerV(GlesCap),
    GetString(GlesStringName),
    DrawBuffers(Vec<u32>),
    ClearBufferFv {
        buffer: u32,
        drawbuffer: i32,
        values: Vec<f32>,
    },
    ReadPixelsToPbo {
        width: u32,
        height: u32,
        offset: usize,
    },
    TexImage2dRgba8FromPbo {
        width: u32,
        height: u32,
        offset: usize,
    },
    CopyBufferSubData {
        read_target: BufferTarget,
        write_target: BufferTarget,
        read_offset: usize,
        write_offset: usize,
        size: usize,
    },
    ReadBufferBytes {
        buffer: u32,
        offset: usize,
        dst_addr: u64,
        byte_len: usize,
    },
    SetUniform1iv {
        name: String,
        values: Vec<i32>,
    },
    SetUniform2fv {
        name: String,
        values: Vec<f32>,
    },
    SetUniform4iv {
        name: String,
        values: Vec<i32>,
    },
    VertexAttribIPointer {
        location: u32,
        size: u8,
        data_type: IntAttribType,
        stride: usize,
        offset: usize,
    },
    SetUniform1ui {
        name: String,
        value: u32,
    },
    SetUniformMat2fv {
        name: String,
        value: [f32; 4],
        transpose: bool,
    },
    SetUniformMat4fvTranspose {
        name: String,
        value: [f32; 16],
        transpose: bool,
    },
    FenceSync,
    ClientWaitSync {
        sync: u32,
        flags: u32,
        timeout_ns: u64,
    },
    DeleteSync(u32),
    TexStorage2d {
        levels: u32,
        format: TextureStorageFormat,
        width: u32,
        height: u32,
    },
    GenSampler,
    DeleteSampler(u32),
    BindSampler {
        unit: u32,
        sampler: Option<u32>,
    },
    SamplerParameterI {
        sampler: u32,
        pname: u32,
        value: i32,
    },
    TexParameterF {
        texture: u32,
        pname: u32,
        value: f32,
    },
    PixelStoreI {
        pname: u32,
        param: i32,
    },
    ActiveTexture(u32),
    GetStringI {
        name: u32,
        index: u32,
    },
    ReadBuffer(u32),
    BindAttribLocation {
        program: u32,
        index: u32,
        name: String,
    },
    CompressedTexImage2d {
        level: i32,
        internal_format: u32,
        width: u32,
        height: u32,
        data_addr: u64,
        byte_len: usize,
    },
    CompressedTexSubImage2d {
        texture: u32,
        level: i32,
        xoffset: u32,
        yoffset: u32,
        width: u32,
        height: u32,
        format: u32,
        data_addr: u64,
        byte_len: usize,
    },
    CopyTexSubImage2d {
        texture: u32,
        level: i32,
        xoffset: u32,
        yoffset: u32,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
    },
    GetActiveUniform {
        program: u32,
        index: u32,
    },
    GetUniformLocation {
        program: u32,
        name: String,
    },
    ReleaseShaderCompiler,
    TexParameterFv {
        texture: u32,
        pname: u32,
        values: Vec<f32>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveUniformInfo {
    pub name: String,
    pub size: i32,
    pub gl_type: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GlesCommandResult {
    Unit,
    Handle(u32),
    FramebufferStatus(FramebufferStatus),
    SyncStatus(SyncStatus),
    U32(u32),
    I32(i32),
    Text(String),
    ActiveUniform(ActiveUniformInfo),
}

pub const EGL_SUCCESS: u32 = 0x3000;
pub const EGL_NOT_INITIALIZED: u32 = 0x3001;
pub const EGL_BAD_ACCESS: u32 = 0x3002;
pub const EGL_BAD_ALLOC: u32 = 0x3003;
pub const EGL_BAD_ATTRIBUTE: u32 = 0x3004;
pub const EGL_BAD_CONFIG: u32 = 0x3005;
pub const EGL_BAD_CONTEXT: u32 = 0x3006;
pub const EGL_BAD_CURRENT_SURFACE: u32 = 0x3007;
pub const EGL_BAD_DISPLAY: u32 = 0x3008;
pub const EGL_BAD_SURFACE: u32 = 0x300D;
pub const EGL_HEIGHT: u32 = 0x3056;
pub const EGL_WIDTH: u32 = 0x3057;
pub const EGL_DEFAULT_DISPLAY: u32 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EglSurfaceKind {
    HiddenWindow,
    Pbuffer,
}

/// Typed EGL 1.5 command packet for `libEGL.so` trap-thunk dispatch into `GuestGlesContext`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EglCommand {
    GetDisplay {
        display_id: u32,
    },
    Initialize {
        display: u32,
        use_angle: bool,
    },
    ChooseConfig {
        display: u32,
        red: u8,
        green: u8,
        blue: u8,
        alpha: u8,
        depth: u8,
        stencil: u8,
    },
    CreateContext {
        display: u32,
        config: u32,
        client_version: u32,
    },
    CreateHiddenWindowSurface {
        display: u32,
        config: u32,
        width: u32,
        height: u32,
    },
    CreatePbufferSurface {
        display: u32,
        config: u32,
        width: u32,
        height: u32,
    },
    MakeCurrent {
        display: u32,
        draw_surface: Option<u32>,
        read_surface: Option<u32>,
        context: Option<u32>,
    },
    SwapInterval {
        display: u32,
        interval: i32,
    },
    SwapBuffers {
        display: u32,
        surface: u32,
    },
    QuerySurface {
        display: u32,
        surface: u32,
        attribute: u32,
    },
    DestroySurface {
        display: u32,
        surface: u32,
    },
    DestroyContext {
        display: u32,
        context: u32,
    },
    Terminate {
        display: u32,
    },
    GetError,
    GetConfigAttrib {
        display: u32,
        config: u32,
        attribute: u32,
    },
    GetCurrentContext,
    GetProcAddress {
        name: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EglCommandResult {
    Unit,
    Handle(u32),
    OptionalHandle(Option<u32>),
    Version { major: i32, minor: i32 },
    Int(i32),
    Bool(bool),
    Error(u32),
}

pub const EGL_BUFFER_SIZE: u32 = 0x3020;
pub const EGL_ALPHA_SIZE: u32 = 0x3021;
pub const EGL_BLUE_SIZE: u32 = 0x3022;
pub const EGL_GREEN_SIZE: u32 = 0x3023;
pub const EGL_RED_SIZE: u32 = 0x3024;
pub const EGL_DEPTH_SIZE: u32 = 0x3025;
pub const EGL_STENCIL_SIZE: u32 = 0x3026;
pub const EGL_CONFIG_ID: u32 = 0x3028;
pub const EGL_NATIVE_RENDERABLE: u32 = 0x302D;
pub const EGL_SAMPLES: u32 = 0x3031;
pub const EGL_SAMPLE_BUFFERS: u32 = 0x3032;
pub const EGL_SURFACE_TYPE: u32 = 0x3033;
pub const EGL_COLOR_BUFFER_TYPE: u32 = 0x303F;
pub const EGL_RENDERABLE_TYPE: u32 = 0x3040;

const SUPPORTED_EGL_GLES_PROCS: &[&str] = &[
    "eglChooseConfig",
    "eglCreateContext",
    "eglCreatePbufferSurface",
    "eglCreateWindowSurface",
    "eglDestroyContext",
    "eglDestroySurface",
    "eglGetConfigAttrib",
    "eglGetCurrentContext",
    "eglGetDisplay",
    "eglGetError",
    "eglGetProcAddress",
    "eglInitialize",
    "eglMakeCurrent",
    "eglQuerySurface",
    "eglSwapBuffers",
    "eglSwapInterval",
    "eglTerminate",
    "glActiveTexture",
    "glAttachShader",
    "glBindAttribLocation",
    "glBindBuffer",
    "glBindBufferBase",
    "glBindBufferRange",
    "glBindFramebuffer",
    "glBindRenderbuffer",
    "glBindSampler",
    "glBindTexture",
    "glBlendFunc",
    "glBlendFuncSeparate",
    "glBlitFramebuffer",
    "glBufferData",
    "glBufferSubData",
    "glCheckFramebufferStatus",
    "glClear",
    "glClearBufferfv",
    "glClearColor",
    "glClearDepthf",
    "glClearStencil",
    "glClientWaitSync",
    "glColorMask",
    "glCompileShader",
    "glCompressedTexImage2D",
    "glCompressedTexSubImage2D",
    "glCopyBufferSubData",
    "glCopyTexSubImage2D",
    "glCreateProgram",
    "glCreateShader",
    "glCullFace",
    "glDeleteBuffers",
    "glDeleteFramebuffers",
    "glDeleteProgram",
    "glDeleteRenderbuffers",
    "glDeleteSamplers",
    "glDeleteShader",
    "glDeleteSync",
    "glDeleteTextures",
    "glDepthFunc",
    "glDepthMask",
    "glDepthRangef",
    "glDisable",
    "glDisableVertexAttribArray",
    "glDrawArrays",
    "glDrawArraysInstanced",
    "glDrawBuffers",
    "glDrawElements",
    "glDrawElementsInstanced",
    "glEnable",
    "glEnableVertexAttribArray",
    "glFenceSync",
    "glFramebufferRenderbuffer",
    "glFramebufferTexture2D",
    "glFrontFace",
    "glGenBuffers",
    "glGenFramebuffers",
    "glGenRenderbuffers",
    "glGenSamplers",
    "glGenTextures",
    "glGenerateMipmap",
    "glGetActiveUniform",
    "glGetError",
    "glGetIntegerv",
    "glGetProgramInfoLog",
    "glGetProgramiv",
    "glGetShaderInfoLog",
    "glGetShaderiv",
    "glGetString",
    "glGetStringi",
    "glGetUniformBlockIndex",
    "glGetUniformLocation",
    "glLinkProgram",
    "glMapBufferRange",
    "glPixelStorei",
    "glPolygonOffset",
    "glReadBuffer",
    "glReadPixels",
    "glReleaseShaderCompiler",
    "glRenderbufferStorage",
    "glSamplerParameteri",
    "glScissor",
    "glShaderSource",
    "glStencilFunc",
    "glStencilMask",
    "glStencilOp",
    "glTexImage2D",
    "glTexParameterf",
    "glTexParameterfv",
    "glTexParameteri",
    "glTexStorage2D",
    "glTexSubImage2D",
    "glUniform1f",
    "glUniform1i",
    "glUniform1iv",
    "glUniform1ui",
    "glUniform2f",
    "glUniform2fv",
    "glUniform3f",
    "glUniform4f",
    "glUniform4iv",
    "glUniformBlockBinding",
    "glUniformMatrix2fv",
    "glUniformMatrix3fv",
    "glUniformMatrix4fv",
    "glUnmapBuffer",
    "glUseProgram",
    "glVertexAttribDivisor",
    "glVertexAttribIPointer",
    "glVertexAttribPointer",
    "glViewport",
];

/// Returns `true` iff `name` is an implemented EGL 1.5 / GLES 3.0 entry point.
pub fn egl_is_proc_supported(name: &str) -> bool {
    SUPPORTED_EGL_GLES_PROCS.binary_search(&name).is_ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EglSurfaceEntry {
    kind: EglSurfaceKind,
    width: u32,
    height: u32,
}

#[derive(Debug)]
struct EglState {
    display_handle: Option<u32>,
    initialized: bool,
    config_handle: Option<u32>,
    contexts: BTreeMap<u32, u32>,
    surfaces: BTreeMap<u32, EglSurfaceEntry>,
    current_context: Option<u32>,
    current_surface: Option<u32>,
    swap_count: u64,
    last_error: u32,
}

impl Default for EglState {
    fn default() -> Self {
        Self {
            display_handle: None,
            initialized: false,
            config_handle: None,
            contexts: BTreeMap::new(),
            surfaces: BTreeMap::new(),
            current_context: None,
            current_surface: None,
            swap_count: 0,
            last_error: EGL_SUCCESS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenderBackendKind {
    Software,
    AngleD3D11,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DrawStats {
    pub draw_calls: u64,
    pub vertices_submitted: u64,
    pub primitives_rasterized: u64,
    pub primitives_culled: u64,
    pub fragments_written: u64,
    pub fragments_depth_rejected: u64,
    pub fragments_stencil_rejected: u64,
    pub fragments_scissor_clipped: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VertexAttrib {
    pub buffer: u32,
    pub size: u8,
    pub stride: usize,
    pub offset: usize,
    pub enabled: bool,
    pub divisor: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AngleProbeInfo {
    pub dll_dir: String,
    pub egl_version: (i32, i32),
    pub gles_version: (i32, i32),
    pub gl_version: String,
    pub gl_vendor: String,
    pub gl_renderer: String,
    pub glsl_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GlesError {
    Memory(MemError),
    InvalidViewport {
        width: u32,
        height: u32,
    },
    InvalidDimensions {
        width: u32,
        height: u32,
    },
    NoSurface,
    ShaderLimit,
    InvalidShaderLength(usize),
    InvalidShaderUtf8,
    InvalidShaderVersion,
    ShaderCompileFailed(String),
    InvalidShader(u32),
    InvalidProgram(u32),
    InvalidBuffer(u32),
    InvalidTexture(u32),
    ProgramLinkFailed(&'static str),
    ProgramLinkError(String),
    NoProgramBound,
    NoBufferBound,
    InvalidDrawRange {
        first: u32,
        count: u32,
        vertex_count: usize,
    },
    UnsupportedDrawMode(u32),
    InvalidUniform(&'static str),
    ResourceLimit(&'static str),
    InvalidAttribLocation(u32),
    InvalidAttribSpec(&'static str),
    NoVertexAttribEnabled,
    InvalidIndexBuffer,
    InvalidIndexRange {
        offset: usize,
        count: u32,
        byte_len: usize,
    },
    IndexOutOfBounds {
        index: u32,
        vertex_count: usize,
    },
    InvalidTextureUnit(u32),
    InvalidFramebuffer(u32),
    InvalidRenderbuffer(u32),
    FramebufferIncomplete(FramebufferStatus),
    InvalidWindowState(&'static str),
    WindowLocked,
    WindowNotLocked,
    WindowSizeMismatch {
        window: (u32, u32),
        surface: (u32, u32),
    },
    InputQueueFull,
    InvalidInputEvent(&'static str),
    AngleUnavailable(String),
    AngleError {
        operation: &'static str,
        code: i32,
    },
    GlError {
        operation: &'static str,
        code: u32,
    },
    UnsupportedHost(&'static str),
}

impl fmt::Display for GlesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Memory(e) => e.fmt(f),
            Self::InvalidViewport { width, height } => {
                write!(f, "invalid GLES viewport/surface size {width}x{height}")
            }
            Self::InvalidDimensions { width, height } => {
                write!(f, "invalid or mismatched GLES dimensions {width}x{height}")
            }
            Self::NoSurface => f.write_str("no active EGL/GLES surface"),
            Self::ShaderLimit => write!(f, "shader object limit {MAX_SHADERS} exceeded"),
            Self::InvalidShaderLength(n) => {
                write!(
                    f,
                    "shader source length {n} outside 1..={MAX_SHADER_SOURCE_BYTES}"
                )
            }
            Self::InvalidShaderUtf8 => f.write_str("shader source is not valid UTF-8"),
            Self::InvalidShaderVersion => {
                f.write_str("shader source must begin with #version 300 es")
            }
            Self::ShaderCompileFailed(msg) => write!(f, "shader compile failed: {msg}"),
            Self::InvalidShader(id) => write!(f, "unknown shader handle {id}"),
            Self::InvalidProgram(id) => write!(f, "unknown program handle {id}"),
            Self::InvalidBuffer(id) => write!(f, "unknown buffer handle {id}"),
            Self::InvalidTexture(id) => write!(f, "unknown texture handle {id}"),
            Self::ProgramLinkFailed(msg) => write!(f, "program link failed: {msg}"),
            Self::ProgramLinkError(msg) => write!(f, "program link failed: {msg}"),
            Self::NoProgramBound => f.write_str("no GLES program bound"),
            Self::NoBufferBound => f.write_str("no GLES vertex buffer bound"),
            Self::InvalidDrawRange {
                first,
                count,
                vertex_count,
            } => write!(
                f,
                "invalid draw range first={first} count={count} for vertex_count={vertex_count}"
            ),
            Self::UnsupportedDrawMode(m) => write!(f, "unsupported GLES draw mode {m:#x}"),
            Self::InvalidUniform(msg) => write!(f, "invalid GLES uniform: {msg}"),
            Self::ResourceLimit(msg) => write!(f, "GLES resource limit exceeded: {msg}"),
            Self::InvalidAttribLocation(loc) => {
                write!(f, "invalid vertex attribute location {loc}")
            }
            Self::InvalidAttribSpec(msg) => write!(f, "invalid vertex attribute spec: {msg}"),
            Self::NoVertexAttribEnabled => {
                f.write_str("vertex attribute location 0 must be enabled for indexed draw")
            }
            Self::InvalidIndexBuffer => f.write_str("no element array (index) buffer bound"),
            Self::InvalidIndexRange {
                offset,
                count,
                byte_len,
            } => write!(
                f,
                "invalid index range offset={offset} count={count} for byte_len={byte_len}"
            ),
            Self::IndexOutOfBounds {
                index,
                vertex_count,
            } => write!(
                f,
                "element index {index} out of bounds for vertex_count={vertex_count}"
            ),
            Self::InvalidTextureUnit(u) => write!(f, "invalid texture unit {u}"),
            Self::InvalidFramebuffer(id) => write!(f, "unknown framebuffer handle {id}"),
            Self::InvalidRenderbuffer(id) => write!(f, "unknown renderbuffer handle {id}"),
            Self::FramebufferIncomplete(status) => {
                write!(
                    f,
                    "framebuffer incomplete: {status:?} ({:#06x})",
                    *status as u32
                )
            }
            Self::InvalidWindowState(msg) => write!(f, "invalid ANativeWindow state: {msg}"),
            Self::WindowLocked => f.write_str("ANativeWindow is already locked"),
            Self::WindowNotLocked => f.write_str("ANativeWindow is not locked"),
            Self::WindowSizeMismatch { window, surface } => write!(
                f,
                "ANativeWindow size {}x{} does not match GLES surface {}x{}",
                window.0, window.1, surface.0, surface.1
            ),
            Self::InputQueueFull => f.write_str("bounded guest input event queue is full"),
            Self::InvalidInputEvent(msg) => write!(f, "invalid input event: {msg}"),
            Self::AngleUnavailable(msg) => write!(f, "host ANGLE backend unavailable: {msg}"),
            Self::AngleError { operation, code } => {
                write!(f, "ANGLE {operation} failed: EGL error {code:#06x}")
            }
            Self::GlError { operation, code } => {
                write!(f, "GLES {operation} failed: GL error {code:#06x}")
            }
            Self::UnsupportedHost(msg) => write!(f, "unsupported host: {msg}"),
        }
    }
}

impl std::error::Error for GlesError {}

impl From<MemError> for GlesError {
    fn from(e: MemError) -> Self {
        Self::Memory(e)
    }
}

// ---------------------------------------------------------------------------
// ANativeWindow surface/resize lifecycle
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurfaceState {
    Created,
    Active,
    Paused,
    Destroyed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurfaceFormat {
    Rgba8888,
    Rgbx8888,
    Rgb565,
}

impl SurfaceFormat {
    pub const fn bytes_per_pixel(self) -> usize {
        match self {
            Self::Rgba8888 | Self::Rgbx8888 => 4,
            Self::Rgb565 => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ANativeWindowBuffer {
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: SurfaceFormat,
}

#[derive(Debug, Clone)]
pub struct ANativeWindow {
    width: u32,
    height: u32,
    format: SurfaceFormat,
    state: SurfaceState,
    ref_count: u32,
    generation: u64,
    locked_pixels: Option<Vec<u8>>,
    last_frame: Vec<u8>,
    present_count: u64,
    resize_count: u64,
}

impl ANativeWindow {
    pub fn new(width: u32, height: u32, format: SurfaceFormat) -> Result<Self, GlesError> {
        validate_surface_dims(width, height)?;
        Ok(Self {
            width,
            height,
            format,
            state: SurfaceState::Created,
            ref_count: 1,
            generation: 1,
            locked_pixels: None,
            last_frame: Vec::new(),
            present_count: 0,
            resize_count: 0,
        })
    }

    pub fn acquire(&mut self) -> Result<u32, GlesError> {
        if self.state == SurfaceState::Destroyed {
            return Err(GlesError::InvalidWindowState("destroyed"));
        }
        self.ref_count = self
            .ref_count
            .checked_add(1)
            .ok_or(GlesError::ResourceLimit("ANativeWindow refcount overflow"))?;
        Ok(self.ref_count)
    }

    pub fn release(&mut self) -> Result<u32, GlesError> {
        if self.ref_count == 0 {
            return Err(GlesError::InvalidWindowState("already released"));
        }
        self.ref_count -= 1;
        if self.ref_count == 0 {
            self.locked_pixels = None;
            self.state = SurfaceState::Destroyed;
        }
        Ok(self.ref_count)
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn format(&self) -> SurfaceFormat {
        self.format
    }

    pub fn state(&self) -> SurfaceState {
        self.state
    }

    pub fn ref_count(&self) -> u32 {
        self.ref_count
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn present_count(&self) -> u64 {
        self.present_count
    }

    pub fn resize_count(&self) -> u64 {
        self.resize_count
    }

    pub fn last_frame(&self) -> Option<&[u8]> {
        if self.last_frame.is_empty() {
            None
        } else {
            Some(&self.last_frame)
        }
    }

    pub fn set_buffers_geometry(
        &mut self,
        width: u32,
        height: u32,
        format: SurfaceFormat,
    ) -> Result<u64, GlesError> {
        if self.state == SurfaceState::Destroyed {
            return Err(GlesError::InvalidWindowState("destroyed"));
        }
        if self.locked_pixels.is_some() {
            return Err(GlesError::WindowLocked);
        }
        validate_surface_dims(width, height)?;
        let changed = width != self.width || height != self.height || format != self.format;
        self.width = width;
        self.height = height;
        self.format = format;
        if changed {
            self.generation = self.generation.saturating_add(1);
            self.resize_count = self.resize_count.saturating_add(1);
            self.last_frame.clear();
        }
        Ok(self.generation)
    }

    pub fn resize(&mut self, width: u32, height: u32) -> Result<u64, GlesError> {
        self.set_buffers_geometry(width, height, self.format)
    }

    pub fn activate(&mut self) -> Result<(), GlesError> {
        if self.state == SurfaceState::Destroyed {
            return Err(GlesError::InvalidWindowState("destroyed"));
        }
        self.state = SurfaceState::Active;
        Ok(())
    }

    pub fn pause(&mut self) -> Result<(), GlesError> {
        if self.state == SurfaceState::Destroyed {
            return Err(GlesError::InvalidWindowState("destroyed"));
        }
        if self.locked_pixels.is_some() {
            return Err(GlesError::WindowLocked);
        }
        self.state = SurfaceState::Paused;
        Ok(())
    }

    pub fn resume(&mut self) -> Result<u64, GlesError> {
        if self.state == SurfaceState::Destroyed {
            return Err(GlesError::InvalidWindowState("destroyed"));
        }
        self.state = SurfaceState::Active;
        self.generation = self.generation.saturating_add(1);
        Ok(self.generation)
    }

    pub fn lock(&mut self) -> Result<(ANativeWindowBuffer, &mut [u8]), GlesError> {
        match self.state {
            SurfaceState::Destroyed => return Err(GlesError::InvalidWindowState("destroyed")),
            SurfaceState::Paused => return Err(GlesError::InvalidWindowState("paused")),
            SurfaceState::Created => self.state = SurfaceState::Active,
            SurfaceState::Active => {}
        }
        if self.locked_pixels.is_some() {
            return Err(GlesError::WindowLocked);
        }
        let byte_len =
            (self.width as usize) * (self.height as usize) * self.format.bytes_per_pixel();
        let buf = self.locked_pixels.insert(vec![0u8; byte_len]);
        let desc = ANativeWindowBuffer {
            width: self.width,
            height: self.height,
            stride: self.width,
            format: self.format,
        };
        Ok((desc, buf.as_mut_slice()))
    }

    pub fn unlock_and_post(&mut self) -> Result<u64, GlesError> {
        let frame = self
            .locked_pixels
            .take()
            .ok_or(GlesError::WindowNotLocked)?;
        self.last_frame = frame;
        self.present_count = self.present_count.saturating_add(1);
        Ok(self.present_count)
    }
}

// ---------------------------------------------------------------------------
// Bounded host -> guest input event queue
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TouchAction {
    Down,
    Move,
    Up,
    Cancel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAction {
    Down,
    Up,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum InputEvent {
    Touch {
        action: TouchAction,
        pointer_id: u32,
        x: f32,
        y: f32,
        timestamp_ns: u64,
    },
    Key {
        action: KeyAction,
        key_code: u32,
        unicode_char: u32,
        repeat: bool,
        timestamp_ns: u64,
    },
    Resize {
        width: u32,
        height: u32,
        timestamp_ns: u64,
    },
}

#[derive(Debug, Clone)]
pub struct InputEventQueue {
    events: VecDeque<InputEvent>,
    capacity: usize,
    dropped_count: u64,
    processed_count: u64,
}

impl InputEventQueue {
    pub fn new(capacity: usize) -> Result<Self, GlesError> {
        if capacity == 0 || capacity > MAX_INPUT_QUEUE_LEN {
            return Err(GlesError::ResourceLimit(
                "input event queue capacity outside 1..=256",
            ));
        }
        Ok(Self {
            events: VecDeque::with_capacity(capacity),
            capacity,
            dropped_count: 0,
            processed_count: 0,
        })
    }

    pub fn push(&mut self, event: InputEvent) -> Result<(), GlesError> {
        match event {
            InputEvent::Touch { x, y, .. } => {
                if !x.is_finite() || !y.is_finite() {
                    return Err(GlesError::InvalidInputEvent("non-finite touch coordinate"));
                }
            }
            InputEvent::Resize { width, height, .. } => {
                validate_surface_dims(width, height)?;
            }
            InputEvent::Key { .. } => {}
        }
        if self.events.len() >= self.capacity {
            self.dropped_count = self.dropped_count.saturating_add(1);
            return Err(GlesError::InputQueueFull);
        }
        self.events.push_back(event);
        Ok(())
    }

    pub fn poll(&mut self) -> Option<InputEvent> {
        let ev = self.events.pop_front()?;
        self.processed_count = self.processed_count.saturating_add(1);
        Some(ev)
    }

    pub fn peek(&self) -> Option<&InputEvent> {
        self.events.front()
    }

    pub fn drain_up_to(&mut self, max: usize) -> Vec<InputEvent> {
        let n = max.min(self.events.len());
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            if let Some(ev) = self.poll() {
                out.push(ev);
            }
        }
        out
    }

    /// Dispatch the next queued event, applying a resize before returning it.
    ///
    /// [`GlesError::WindowLocked`] leaves the resize queued and unprocessed.
    /// Unlock and post the buffer, then retry without enqueuing the resize again.
    /// Other resize errors consume the event as usual.
    pub fn dispatch_next_to_window(
        &mut self,
        window: &mut ANativeWindow,
    ) -> Result<Option<InputEvent>, GlesError> {
        let Some(InputEvent::Resize { width, height, .. }) = self.peek().copied() else {
            return Ok(self.poll());
        };
        match window.resize(width, height) {
            Err(GlesError::WindowLocked) => Err(GlesError::WindowLocked),
            resized => {
                let event = self.poll();
                resized.map(|_| event)
            }
        }
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped_count
    }

    pub fn processed_count(&self) -> u64 {
        self.processed_count
    }

    pub fn clear(&mut self) {
        self.events.clear();
    }
}

// ---------------------------------------------------------------------------
// Internal software GLES state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Surface {
    width: u32,
    height: u32,
    pixels: Vec<u8>,
    depth: Vec<f32>,
    stencil: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
struct Viewport {
    x: u32,
    y: u32,
    width: u32,
    height: u32,
}

#[derive(Debug, Clone)]
struct Shader {
    kind: ShaderKind,
    _source: String,
    compiled: bool,
    info_log: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BufferBinding {
    buffer: u32,
    offset: usize,
    size: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UniformBlockInfo {
    name: String,
    binding: Option<u32>,
    color_offset: Option<usize>,
    mvp_offset: Option<usize>,
}

fn align_up(value: usize, align: usize) -> usize {
    let rem = value % align;
    if rem == 0 {
        value
    } else {
        value + (align - rem)
    }
}

fn strip_glsl_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

fn parse_std140_blocks_from_source(src: &str, out: &mut Vec<UniformBlockInfo>) {
    let clean = strip_glsl_comments(src);
    let mut search = clean.as_str();
    while let Some(pos) = search.find("uniform") {
        let before_ok = pos == 0
            || !search.as_bytes()[pos - 1].is_ascii_alphanumeric()
                && search.as_bytes()[pos - 1] != b'_';
        let after_idx = pos + "uniform".len();
        let after_ok = after_idx < search.len()
            && !search.as_bytes()[after_idx].is_ascii_alphanumeric()
            && search.as_bytes()[after_idx] != b'_';
        search = &search[after_idx..];
        if !before_ok || !after_ok {
            continue;
        }
        let rest = search.trim_start();
        let name_end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        if name_end == 0 {
            continue;
        }
        let block_name = &rest[..name_end];
        let after_name = rest[name_end..].trim_start();
        if !after_name.starts_with('{') {
            continue;
        }
        let body_start = 1;
        let Some(body_end) = after_name[body_start..].find('}') else {
            continue;
        };
        let body = &after_name[body_start..body_start + body_end];
        let mut offset = 0usize;
        let mut color_offset = None;
        let mut mvp_offset = None;
        for decl in body.split(';') {
            let mut toks = decl.split_whitespace();
            let Some(ty) = toks.next() else { continue };
            let Some(raw_field) = toks.next() else {
                continue;
            };
            let field = raw_field.split('[').next().unwrap_or(raw_field);
            match ty {
                "mat4" => {
                    offset = align_up(offset, 16);
                    if field == "u_mvp" || mvp_offset.is_none() {
                        mvp_offset = Some(offset);
                    }
                    offset += 64;
                }
                "vec4" => {
                    offset = align_up(offset, 16);
                    if field == "u_color" || color_offset.is_none() {
                        color_offset = Some(offset);
                    }
                    offset += 16;
                }
                "vec3" | "ivec3" | "uvec3" | "bvec3" => {
                    offset = align_up(offset, 16);
                    offset += 16;
                }
                "vec2" | "ivec2" | "uvec2" | "bvec2" => {
                    offset = align_up(offset, 8);
                    offset += 8;
                }
                "float" | "int" | "uint" | "bool" => {
                    offset = align_up(offset, 4);
                    offset += 4;
                }
                _ => {}
            }
        }
        if let Some(existing) = out.iter_mut().find(|b| b.name == block_name) {
            if existing.color_offset.is_none() {
                existing.color_offset = color_offset;
            }
            if existing.mvp_offset.is_none() {
                existing.mvp_offset = mvp_offset;
            }
        } else {
            out.push(UniformBlockInfo {
                name: block_name.to_owned(),
                binding: None,
                color_offset,
                mvp_offset,
            });
        }
        search = &after_name[body_start + body_end + 1..];
    }
}

fn parse_std140_uniform_blocks(vs: &str, fs: &str) -> Vec<UniformBlockInfo> {
    let mut blocks = Vec::new();
    parse_std140_blocks_from_source(vs, &mut blocks);
    parse_std140_blocks_from_source(fs, &mut blocks);
    blocks
}

fn glsl_type_to_gl(ty: &str) -> u32 {
    match ty {
        "float" => 0x1406,
        "vec2" => 0x8B50,
        "vec3" => 0x8B51,
        "vec4" => 0x8B52,
        "int" => 0x1404,
        "ivec2" => 0x8B53,
        "ivec3" => 0x8B54,
        "ivec4" => 0x8B55,
        "uint" => 0x1405,
        "bool" => 0x8B56,
        "mat2" => 0x8B5A,
        "mat3" => 0x8B5B,
        "mat4" => 0x8B5C,
        "sampler2D" => 0x8B5E,
        _ => 0,
    }
}

fn parse_active_uniforms_from_source(src: &str, out: &mut Vec<ActiveUniformInfo>) {
    let clean = strip_glsl_comments(src);
    let mut search = clean.as_str();
    while let Some(pos) = search.find("uniform") {
        let before_ok = pos == 0
            || (!search.as_bytes()[pos - 1].is_ascii_alphanumeric()
                && search.as_bytes()[pos - 1] != b'_');
        let after_idx = pos + "uniform".len();
        let after_ok = after_idx < search.len()
            && !search.as_bytes()[after_idx].is_ascii_alphanumeric()
            && search.as_bytes()[after_idx] != b'_';
        search = &search[after_idx..];
        if !before_ok || !after_ok {
            continue;
        }
        let rest = search.trim_start();
        let Some(semi) = rest.find(';') else { continue };
        let stmt = &rest[..semi];
        if stmt.contains('{') {
            if let Some(close) = rest.find('}') {
                search = &rest[close + 1..];
            }
            continue;
        }
        let mut toks = stmt.split_whitespace();
        let mut tok = toks.next();
        while matches!(tok, Some("lowp" | "mediump" | "highp")) {
            tok = toks.next();
        }
        let (Some(ty), Some(raw_name)) = (tok, toks.next()) else {
            continue;
        };
        let gl_type = glsl_type_to_gl(ty);
        if gl_type == 0 {
            continue;
        }
        let (name, size) = if let Some(b) = raw_name.find('[') {
            let n = &raw_name[..b];
            let sz_str = raw_name[b + 1..].trim_end_matches(']');
            let sz = sz_str.parse::<i32>().ok().filter(|&v| v > 0).unwrap_or(1);
            (format!("{n}[0]"), sz)
        } else {
            (raw_name.to_owned(), 1)
        };
        if !out.iter().any(|u| u.name == name) {
            out.push(ActiveUniformInfo {
                name,
                size,
                gl_type,
            });
        }
        search = &rest[semi + 1..];
    }
}

fn parse_active_uniforms(vs: &str, fs: &str) -> Vec<ActiveUniformInfo> {
    let mut out = Vec::new();
    parse_active_uniforms_from_source(vs, &mut out);
    parse_active_uniforms_from_source(fs, &mut out);
    out
}

#[derive(Debug, Clone)]
struct Program {
    _vs: u32,
    _fs: u32,
    linked: bool,
    info_log: String,
    uniforms_1i: BTreeMap<String, i32>,
    uniforms_1ui: BTreeMap<String, u32>,
    uniforms_1f: BTreeMap<String, f32>,
    uniforms_2f: BTreeMap<String, [f32; 2]>,
    uniforms_3f: BTreeMap<String, [f32; 3]>,
    uniforms_4f: BTreeMap<String, [f32; 4]>,
    uniforms_mat2: BTreeMap<String, [f32; 4]>,
    uniforms_mat3: BTreeMap<String, [f32; 9]>,
    uniforms_mat4: BTreeMap<String, [f32; 16]>,
    uniforms_1iv: BTreeMap<String, Vec<i32>>,
    uniforms_2fv: BTreeMap<String, Vec<f32>>,
    uniforms_4iv: BTreeMap<String, Vec<i32>>,
    uniform_blocks: Vec<UniformBlockInfo>,
    active_uniforms: Vec<ActiveUniformInfo>,
    attrib_bindings: BTreeMap<String, u32>,
}

#[derive(Debug, Clone)]
struct Buffer {
    target: BufferTarget,
    bytes: Vec<u8>,
    _stride_bytes: usize,
    vertex_count: usize,
    _index_type: Option<IndexType>,
}

#[derive(Debug, Clone)]
struct Texture {
    width: u32,
    height: u32,
    rgba8: Vec<u8>,
    depth_data: Option<Vec<f32>>,
    mipmaps: Vec<(u32, u32, Vec<u8>)>,
    immutable_levels: u32,
    lod_bounds: [f32; 2],
    params: TextureParams,
}

#[derive(Debug, Clone)]
struct Renderbuffer {
    format: Option<RenderbufferFormat>,
    width: u32,
    height: u32,
    rgba8: Vec<u8>,
    depth: Vec<f32>,
    stencil: Vec<u8>,
}

#[derive(Debug, Clone)]
struct Framebuffer {
    software_draw_color_enabled: bool,
    color_attachment: Option<u32>,
    color_rbo: Option<u32>,
    depth_tex: Option<u32>,
    depth_rbo: Option<u32>,
    depth: Vec<f32>,
    stencil: Vec<u8>,
    depth_dims: (u32, u32),
}

struct FboTarget {
    fbo_id: u32,
    color_tex_id: Option<u32>,
    color_rbo_id: Option<u32>,
    depth_tex_id: Option<u32>,
    depth_rbo_id: Option<u32>,
}

#[inline]
fn validate_surface_dims(width: u32, height: u32) -> Result<(), GlesError> {
    if width == 0 || height == 0 || width > MAX_SURFACE_DIM || height > MAX_SURFACE_DIM {
        return Err(GlesError::InvalidViewport { width, height });
    }
    Ok(())
}

#[inline]
fn clamp01(v: f32) -> f32 {
    if v.is_nan() { 0.0 } else { v.clamp(0.0, 1.0) }
}

#[inline]
fn quantize_unorm8(v: f32) -> u8 {
    (clamp01(v) * 255.0).round() as u8
}

#[inline]
fn validate_uniform_name(name: &str) -> Result<(), GlesError> {
    if name.is_empty() || name.len() > 128 {
        return Err(GlesError::InvalidUniform("empty or oversized uniform name"));
    }
    Ok(())
}

fn validate_glsl_syntax(source: &str) -> Result<(), String> {
    let mut braces = 0i32;
    let mut parens = 0i32;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let bytes = source.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        let next = bytes.get(i + 1).copied();
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if in_block_comment {
            if b == b'*' && next == Some(b'/') {
                in_block_comment = false;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if b == b'/' && next == Some(b'/') {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if b == b'/' && next == Some(b'*') {
            in_block_comment = true;
            i += 2;
            continue;
        }
        match b {
            b'{' => braces += 1,
            b'}' => {
                braces -= 1;
                if braces < 0 {
                    return Err("unmatched '}' in shader source".to_owned());
                }
            }
            b'(' => parens += 1,
            b')' => {
                parens -= 1;
                if parens < 0 {
                    return Err("unmatched ')' in shader source".to_owned());
                }
            }
            _ => {}
        }
        i += 1;
    }
    if in_block_comment {
        return Err("unterminated block comment in shader source".to_owned());
    }
    if braces != 0 {
        return Err("unbalanced '{' / '}' in shader source".to_owned());
    }
    if parens != 0 {
        return Err("unbalanced '(' / ')' in shader source".to_owned());
    }
    Ok(())
}

#[inline]
fn mul_mat4_vec4(m: &[f32; 16], v: [f32; 4]) -> [f32; 4] {
    [
        m[0] * v[0] + m[4] * v[1] + m[8] * v[2] + m[12] * v[3],
        m[1] * v[0] + m[5] * v[1] + m[9] * v[2] + m[13] * v[3],
        m[2] * v[0] + m[6] * v[1] + m[10] * v[2] + m[14] * v[3],
        m[3] * v[0] + m[7] * v[1] + m[11] * v[2] + m[15] * v[3],
    ]
}

#[inline]
fn blend_factor_value(factor: BlendFactor, src_a: f32, dst_a: f32) -> f32 {
    match factor {
        BlendFactor::Zero => 0.0,
        BlendFactor::One => 1.0,
        BlendFactor::SrcAlpha => src_a,
        BlendFactor::OneMinusSrcAlpha => 1.0 - src_a,
        BlendFactor::DstAlpha => dst_a,
        BlendFactor::OneMinusDstAlpha => 1.0 - dst_a,
    }
}

#[inline]
fn depth_passes(func: DepthFunc, incoming: f32, stored: f32) -> bool {
    match func {
        DepthFunc::Never => false,
        DepthFunc::Less => incoming < stored,
        DepthFunc::Equal => (incoming - stored).abs() <= 1e-6,
        DepthFunc::LessOrEqual => incoming <= stored,
        DepthFunc::Greater => incoming > stored,
        DepthFunc::Always => true,
    }
}

#[inline]
fn wrap_tex_coord(coord: f32, wrap: TextureWrap) -> f32 {
    match wrap {
        TextureWrap::ClampToEdge => coord.clamp(0.0, 1.0),
        TextureWrap::Repeat => coord - coord.floor(),
    }
}

fn sample_texture_rgba(tex: &Texture, u: f32, v: f32) -> [f32; 4] {
    let w = tex.width as i32;
    let h = tex.height as i32;
    let fetch = |x: i32, y: i32| -> [f32; 4] {
        let cx = match tex.params.wrap_s {
            TextureWrap::ClampToEdge => x.clamp(0, w - 1),
            TextureWrap::Repeat => x.rem_euclid(w),
        } as usize;
        let cy = match tex.params.wrap_t {
            TextureWrap::ClampToEdge => y.clamp(0, h - 1),
            TextureWrap::Repeat => y.rem_euclid(h),
        } as usize;
        let off = (cy * tex.width as usize + cx) * 4;
        if let Some(depth_buf) = tex.depth_data.as_ref() {
            let d = clamp01(depth_buf[cy * tex.width as usize + cx]);
            [d, 0.0, 0.0, 1.0]
        } else {
            [
                f32::from(tex.rgba8[off]) / 255.0,
                f32::from(tex.rgba8[off + 1]) / 255.0,
                f32::from(tex.rgba8[off + 2]) / 255.0,
                f32::from(tex.rgba8[off + 3]) / 255.0,
            ]
        }
    };

    let wu = wrap_tex_coord(u, tex.params.wrap_s);
    let wv = wrap_tex_coord(v, tex.params.wrap_t);

    match tex.params.mag_filter {
        TextureFilter::Nearest => {
            let tx = (wu * tex.width as f32).floor() as i32;
            let ty = (wv * tex.height as f32).floor() as i32;
            fetch(tx, ty)
        }
        TextureFilter::Linear => {
            let fx = wu * tex.width as f32 - 0.5;
            let fy = wv * tex.height as f32 - 0.5;
            let x0 = fx.floor() as i32;
            let y0 = fy.floor() as i32;
            let tx = fx - x0 as f32;
            let ty = fy - y0 as f32;
            let c00 = fetch(x0, y0);
            let c10 = fetch(x0 + 1, y0);
            let c01 = fetch(x0, y0 + 1);
            let c11 = fetch(x0 + 1, y0 + 1);
            let mut out = [0.0f32; 4];
            for i in 0..4 {
                let top = c00[i] + (c10[i] - c00[i]) * tx;
                let bot = c01[i] + (c11[i] - c01[i]) * tx;
                out[i] = top + (bot - top) * ty;
            }
            out
        }
    }
}

#[derive(Clone, Copy)]
struct RasterVertex {
    sx: f32,
    sy: f32,
    sz: f32,
    inv_w: f32,
    uv: [f32; 2],
    color: [f32; 4],
}

#[inline]
fn stencil_passes(func: StencilFunc, reference: u8, stored: u8, mask: u8) -> bool {
    let r = reference & mask;
    let s = stored & mask;
    match func {
        StencilFunc::Never => false,
        StencilFunc::Less => r < s,
        StencilFunc::Equal => r == s,
        StencilFunc::LessOrEqual => r <= s,
        StencilFunc::Greater => r > s,
        StencilFunc::NotEqual => r != s,
        StencilFunc::GreaterOrEqual => r >= s,
        StencilFunc::Always => true,
    }
}

#[inline]
fn apply_stencil_op(op: StencilOp, stored: u8, reference: u8, write_mask: u8) -> u8 {
    let next = match op {
        StencilOp::Keep => stored,
        StencilOp::Zero => 0,
        StencilOp::Replace => reference,
        StencilOp::Incr => stored.saturating_add(1),
        StencilOp::Decr => stored.saturating_sub(1),
        StencilOp::Invert => !stored,
        StencilOp::IncrWrap => stored.wrapping_add(1),
        StencilOp::DecrWrap => stored.wrapping_sub(1),
    };
    (stored & !write_mask) | (next & write_mask)
}

#[derive(Clone, Copy)]
struct RasterConfig {
    vp: Viewport,
    scissor: Option<Viewport>,
    blend_enabled: bool,
    blend_src_rgb: BlendFactor,
    blend_dst_rgb: BlendFactor,
    blend_src_alpha: BlendFactor,
    blend_dst_alpha: BlendFactor,
    cull_face_enabled: bool,
    cull_mode: CullMode,
    front_face: FrontFace,
    depth_test: bool,
    depth_mask: bool,
    depth_func: DepthFunc,
    polygon_offset_fill: bool,
    polygon_offset_factor: f32,
    polygon_offset_units: f32,
    stencil_test: bool,
    stencil_func: StencilFunc,
    stencil_ref: u8,
    stencil_func_mask: u8,
    stencil_write_mask: u8,
    stencil_sfail: StencilOp,
    stencil_dpfail: StencilOp,
    stencil_dppass: StencilOp,
    color_mask: [bool; 4],
}

impl RasterConfig {
    #[inline]
    fn inside_scissor(&self, px: u32, py: u32) -> bool {
        match self.scissor {
            None => true,
            Some(sc) => px >= sc.x && px < sc.x + sc.width && py >= sc.y && py < sc.y + sc.height,
        }
    }
}

fn write_fragment(
    surf: &mut Surface,
    cfg: &RasterConfig,
    stats: &mut DrawStats,
    px: u32,
    py: u32,
    depth: f32,
    src: [f32; 4],
) {
    if px >= surf.width || py >= surf.height {
        return;
    }
    if px < cfg.vp.x
        || px >= cfg.vp.x + cfg.vp.width
        || py < cfg.vp.y
        || py >= cfg.vp.y + cfg.vp.height
    {
        return;
    }
    if !cfg.inside_scissor(px, py) {
        stats.fragments_scissor_clipped = stats.fragments_scissor_clipped.saturating_add(1);
        return;
    }
    let idx = (py as usize) * (surf.width as usize) + (px as usize);
    if cfg.stencil_test
        && !stencil_passes(
            cfg.stencil_func,
            cfg.stencil_ref,
            surf.stencil[idx],
            cfg.stencil_func_mask,
        )
    {
        surf.stencil[idx] = apply_stencil_op(
            cfg.stencil_sfail,
            surf.stencil[idx],
            cfg.stencil_ref,
            cfg.stencil_write_mask,
        );
        stats.fragments_stencil_rejected = stats.fragments_stencil_rejected.saturating_add(1);
        return;
    }
    if cfg.depth_test && !depth_passes(cfg.depth_func, depth, surf.depth[idx]) {
        if cfg.stencil_test {
            surf.stencil[idx] = apply_stencil_op(
                cfg.stencil_dpfail,
                surf.stencil[idx],
                cfg.stencil_ref,
                cfg.stencil_write_mask,
            );
        }
        stats.fragments_depth_rejected = stats.fragments_depth_rejected.saturating_add(1);
        return;
    }
    if cfg.stencil_test {
        surf.stencil[idx] = apply_stencil_op(
            cfg.stencil_dppass,
            surf.stencil[idx],
            cfg.stencil_ref,
            cfg.stencil_write_mask,
        );
    }
    if cfg.depth_test && cfg.depth_mask {
        surf.depth[idx] = clamp01(depth);
    }

    let s_off = idx * 4;
    if surf.pixels.is_empty() {
        stats.fragments_written = stats.fragments_written.saturating_add(1);
        return;
    }
    let dst = [
        f32::from(surf.pixels[s_off]) / 255.0,
        f32::from(surf.pixels[s_off + 1]) / 255.0,
        f32::from(surf.pixels[s_off + 2]) / 255.0,
        f32::from(surf.pixels[s_off + 3]) / 255.0,
    ];
    let final_rgba = if cfg.blend_enabled {
        let sa = clamp01(src[3]);
        let sf_rgb = blend_factor_value(cfg.blend_src_rgb, sa, dst[3]);
        let df_rgb = blend_factor_value(cfg.blend_dst_rgb, sa, dst[3]);
        let sf_a = blend_factor_value(cfg.blend_src_alpha, sa, dst[3]);
        let df_a = blend_factor_value(cfg.blend_dst_alpha, sa, dst[3]);
        [
            clamp01(src[0] * sf_rgb + dst[0] * df_rgb),
            clamp01(src[1] * sf_rgb + dst[1] * df_rgb),
            clamp01(src[2] * sf_rgb + dst[2] * df_rgb),
            clamp01(sa * sf_a + dst[3] * df_a),
        ]
    } else {
        [
            clamp01(src[0]),
            clamp01(src[1]),
            clamp01(src[2]),
            clamp01(src[3]),
        ]
    };

    for c in 0..4 {
        if cfg.color_mask[c] {
            surf.pixels[s_off + c] = quantize_unorm8(final_rgba[c]);
        }
    }
    stats.fragments_written = stats.fragments_written.saturating_add(1);
}

#[inline]
fn edge_fn(ax: f32, ay: f32, bx: f32, by: f32, px: f32, py: f32) -> f32 {
    (px - ax) * (by - ay) - (py - ay) * (bx - ax)
}

fn rasterize_triangle(
    surf: &mut Surface,
    cfg: &RasterConfig,
    tex: Option<&Texture>,
    u_color: [f32; 4],
    stats: &mut DrawStats,
    v0: RasterVertex,
    v1: RasterVertex,
    v2: RasterVertex,
) {
    let area = edge_fn(v0.sx, v0.sy, v1.sx, v1.sy, v2.sx, v2.sy);
    if !area.is_finite() || area.abs() < 1e-6 {
        return;
    }
    if cfg.cull_face_enabled {
        // In bottom-up Y-up GL screen coordinates with edge_fn=(px-ax)*(by-ay)-(py-ay)*(bx-ax),
        // CCW triangles have negative signed area and CW triangles have positive signed area.
        let is_front = match cfg.front_face {
            FrontFace::Ccw => area < 0.0,
            FrontFace::Cw => area > 0.0,
        };
        let culled = match cfg.cull_mode {
            CullMode::FrontAndBack => true,
            CullMode::Front => is_front,
            CullMode::Back => !is_front,
        };
        if culled {
            stats.primitives_culled = stats.primitives_culled.saturating_add(1);
            return;
        }
    }
    stats.primitives_rasterized = stats.primitives_rasterized.saturating_add(1);

    let min_x = v0
        .sx
        .min(v1.sx)
        .min(v2.sx)
        .floor()
        .max(cfg.vp.x as f32)
        .max(0.0) as u32;
    let max_x = (v0
        .sx
        .max(v1.sx)
        .max(v2.sx)
        .ceil()
        .min((cfg.vp.x + cfg.vp.width) as f32)
        .min(surf.width as f32)
        .max(0.0)) as u32;
    let min_y = v0
        .sy
        .min(v1.sy)
        .min(v2.sy)
        .floor()
        .max(cfg.vp.y as f32)
        .max(0.0) as u32;
    let max_y = (v0
        .sy
        .max(v1.sy)
        .max(v2.sy)
        .ceil()
        .min((cfg.vp.y + cfg.vp.height) as f32)
        .min(surf.height as f32)
        .max(0.0)) as u32;

    let (v0, v1, v2, area) = if area < 0.0 {
        (v0, v2, v1, -area)
    } else {
        (v0, v1, v2, area)
    };
    let is_top_left = |a: RasterVertex, b: RasterVertex| -> bool {
        let dy = b.sy - a.sy;
        let dx = b.sx - a.sx;
        dy > 1e-6 || (dy.abs() <= 1e-6 && dx < 0.0)
    };
    let tl0 = is_top_left(v1, v2);
    let tl1 = is_top_left(v2, v0);
    let tl2 = is_top_left(v0, v1);

    let inv_area = 1.0 / area;
    let depth_bias = if cfg.polygon_offset_fill {
        let dz_dx = ((v0.sz - v2.sz) * (v1.sy - v2.sy) - (v1.sz - v2.sz) * (v0.sy - v2.sy)).abs()
            * inv_area;
        let dz_dy = ((v1.sz - v2.sz) * (v0.sx - v2.sx) - (v0.sz - v2.sz) * (v1.sx - v2.sx)).abs()
            * inv_area;
        let slope = dz_dx.max(dz_dy);
        const DEPTH_UNIT_24: f32 = 1.0 / 16_777_216.0;
        cfg.polygon_offset_factor * slope + cfg.polygon_offset_units * DEPTH_UNIT_24
    } else {
        0.0
    };
    const EDGE_EPS: f32 = 1e-5;
    for py in min_y..max_y {
        let cy = py as f32 + 0.5;
        for px in min_x..max_x {
            let cx = px as f32 + 0.5;
            let w0 = edge_fn(v1.sx, v1.sy, v2.sx, v2.sy, cx, cy);
            let w1 = edge_fn(v2.sx, v2.sy, v0.sx, v0.sy, cx, cy);
            let w2 = edge_fn(v0.sx, v0.sy, v1.sx, v1.sy, cx, cy);
            let pass = |w: f32, tl: bool| w > EDGE_EPS || (w.abs() <= EDGE_EPS && tl);
            if !pass(w0, tl0) || !pass(w1, tl1) || !pass(w2, tl2) {
                continue;
            }
            let b0 = w0 * inv_area;
            let b1 = w1 * inv_area;
            let b2 = w2 * inv_area;
            let depth = clamp01(b0 * v0.sz + b1 * v1.sz + b2 * v2.sz + depth_bias);

            let p0 = b0 * v0.inv_w;
            let p1 = b1 * v1.inv_w;
            let p2 = b2 * v2.inv_w;
            let denom = p0 + p1 + p2;
            if denom.abs() < 1e-9 || !denom.is_finite() {
                continue;
            }
            let inv_denom = 1.0 / denom;

            let mut frag = [
                (p0 * v0.color[0] + p1 * v1.color[0] + p2 * v2.color[0]) * inv_denom * u_color[0],
                (p0 * v0.color[1] + p1 * v1.color[1] + p2 * v2.color[1]) * inv_denom * u_color[1],
                (p0 * v0.color[2] + p1 * v1.color[2] + p2 * v2.color[2]) * inv_denom * u_color[2],
                (p0 * v0.color[3] + p1 * v1.color[3] + p2 * v2.color[3]) * inv_denom * u_color[3],
            ];
            if let Some(t) = tex {
                let u = (p0 * v0.uv[0] + p1 * v1.uv[0] + p2 * v2.uv[0]) * inv_denom;
                let v = (p0 * v0.uv[1] + p1 * v1.uv[1] + p2 * v2.uv[1]) * inv_denom;
                let texel = sample_texture_rgba(t, u, v);
                for c in 0..4 {
                    frag[c] *= texel[c];
                }
            }
            write_fragment(surf, cfg, stats, px, py, depth, frag);
        }
    }
}

fn rasterize_line(
    surf: &mut Surface,
    cfg: &RasterConfig,
    tex: Option<&Texture>,
    u_color: [f32; 4],
    stats: &mut DrawStats,
    v0: RasterVertex,
    v1: RasterVertex,
) {
    let dx = v1.sx - v0.sx;
    let dy = v1.sy - v0.sy;
    let steps = dx.abs().max(dy.abs()).ceil() as i32;
    if steps < 0 || !dx.is_finite() || !dy.is_finite() {
        return;
    }
    stats.primitives_rasterized = stats.primitives_rasterized.saturating_add(1);
    let count = steps.max(1);
    for s in 0..=count {
        let t = s as f32 / count as f32;
        let x = v0.sx + dx * t;
        let y = v0.sy + dy * t;
        if x < 0.0 || y < 0.0 {
            continue;
        }
        let depth = v0.sz + (v1.sz - v0.sz) * t;
        let mut frag = [
            (v0.color[0] + (v1.color[0] - v0.color[0]) * t) * u_color[0],
            (v0.color[1] + (v1.color[1] - v0.color[1]) * t) * u_color[1],
            (v0.color[2] + (v1.color[2] - v0.color[2]) * t) * u_color[2],
            (v0.color[3] + (v1.color[3] - v0.color[3]) * t) * u_color[3],
        ];
        if let Some(tx) = tex {
            let u = v0.uv[0] + (v1.uv[0] - v0.uv[0]) * t;
            let v = v0.uv[1] + (v1.uv[1] - v0.uv[1]) * t;
            let texel = sample_texture_rgba(tx, u, v);
            for c in 0..4 {
                frag[c] *= texel[c];
            }
        }
        write_fragment(
            surf,
            cfg,
            stats,
            x.floor() as u32,
            y.floor() as u32,
            depth,
            frag,
        );
    }
}

fn read_vertex_vec4(
    buffers: &BTreeMap<u32, Buffer>,
    attrib: &VertexAttrib,
    vertex_index: usize,
) -> Result<[f32; 4], GlesError> {
    let buf = buffers
        .get(&attrib.buffer)
        .ok_or(GlesError::InvalidBuffer(attrib.buffer))?;
    let start = vertex_index
        .checked_mul(attrib.stride)
        .and_then(|base| base.checked_add(attrib.offset))
        .ok_or(GlesError::InvalidDrawRange {
            first: vertex_index as u32,
            count: 1,
            vertex_count: buf.vertex_count,
        })?;
    let needed = attrib.size as usize * 4;
    let end = start
        .checked_add(needed)
        .ok_or(GlesError::InvalidDrawRange {
            first: vertex_index as u32,
            count: 1,
            vertex_count: buf.vertex_count,
        })?;
    if end > buf.bytes.len() {
        return Err(GlesError::InvalidDrawRange {
            first: vertex_index as u32,
            count: 1,
            vertex_count: buf.vertex_count,
        });
    }
    let mut out = [0.0f32, 0.0, 0.0, 1.0];
    for c in 0..attrib.size as usize {
        let off = start + c * 4;
        let arr = [
            buf.bytes[off],
            buf.bytes[off + 1],
            buf.bytes[off + 2],
            buf.bytes[off + 3],
        ];
        out[c] = f32::from_le_bytes(arr);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// GuestGlesContext
// ---------------------------------------------------------------------------

pub struct GuestGlesContext {
    surface: Option<Surface>,
    viewport: Option<Viewport>,
    scissor: Option<Viewport>,
    scissor_enabled: bool,
    blend_enabled: bool,
    blend_src_rgb: BlendFactor,
    blend_dst_rgb: BlendFactor,
    blend_src_alpha: BlendFactor,
    blend_dst_alpha: BlendFactor,
    cull_face_enabled: bool,
    cull_mode: CullMode,
    front_face: FrontFace,
    depth_test: bool,
    depth_mask: bool,
    depth_func: DepthFunc,
    polygon_offset_fill: bool,
    polygon_offset_factor: f32,
    polygon_offset_units: f32,
    stencil_test: bool,
    stencil_func: StencilFunc,
    stencil_ref: u8,
    stencil_func_mask: u8,
    stencil_write_mask: u8,
    stencil_sfail: StencilOp,
    stencil_dpfail: StencilOp,
    stencil_dppass: StencilOp,
    color_mask: [bool; 4],
    clear_rgba: [f32; 4],
    clear_depth_val: f32,
    depth_near: f32,
    depth_far: f32,
    clear_stencil_val: u8,
    unpack_alignment: u32,
    pack_alignment: u32,
    shaders: BTreeMap<u32, Shader>,
    programs: BTreeMap<u32, Program>,
    buffers: BTreeMap<u32, Buffer>,
    textures: BTreeMap<u32, Texture>,
    samplers: BTreeMap<u32, TextureParams>,
    framebuffers: BTreeMap<u32, Framebuffer>,
    renderbuffers: BTreeMap<u32, Renderbuffer>,
    syncs: BTreeMap<u32, ()>,
    bound_framebuffer: Option<u32>,
    bound_read_framebuffer: Option<u32>,
    bound_renderbuffer: Option<u32>,
    bound_program: Option<u32>,
    bound_buffer: Option<u32>,
    bound_element_buffer: Option<u32>,
    bound_pixel_pack_buffer: Option<u32>,
    bound_pixel_unpack_buffer: Option<u32>,
    bound_uniform_buffer: Option<u32>,
    bound_copy_read_buffer: Option<u32>,
    bound_copy_write_buffer: Option<u32>,
    uniform_buffer_bindings: [Option<BufferBinding>; MAX_UNIFORM_BUFFER_BINDINGS],
    draw_buffers: Vec<u32>,
    software_default_draw_color_enabled: bool,
    read_buffer: u32,
    last_error: u32,
    active_texture_unit: u32,
    bound_textures: [Option<u32>; MAX_TEXTURE_UNITS],
    bound_samplers: [Option<u32>; MAX_TEXTURE_UNITS],
    attribs: [Option<VertexAttrib>; MAX_VERTEX_ATTRIBS],
    attrib_int_types: [Option<IntAttribType>; MAX_VERTEX_ATTRIBS],
    window_generation: Option<u64>,
    stats: DrawStats,
    angle: Option<AngleBackend>,
    egl: EglState,
    next_id: u32,
}

impl fmt::Debug for GuestGlesContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuestGlesContext")
            .field("backend", &self.backend_kind())
            .field(
                "surface",
                &self.surface.as_ref().map(|s| (s.width, s.height)),
            )
            .field("bound_program", &self.bound_program)
            .field("bound_buffer", &self.bound_buffer)
            .field("bound_element_buffer", &self.bound_element_buffer)
            .field("stats", &self.stats)
            .finish()
    }
}

impl Default for GuestGlesContext {
    fn default() -> Self {
        Self::new()
    }
}

impl GuestGlesContext {
    pub fn new() -> Self {
        Self {
            surface: None,
            viewport: None,
            scissor: None,
            scissor_enabled: false,
            blend_enabled: false,
            blend_src_rgb: BlendFactor::SrcAlpha,
            blend_dst_rgb: BlendFactor::OneMinusSrcAlpha,
            blend_src_alpha: BlendFactor::SrcAlpha,
            blend_dst_alpha: BlendFactor::OneMinusSrcAlpha,
            cull_face_enabled: false,
            cull_mode: CullMode::Back,
            front_face: FrontFace::Ccw,
            depth_test: false,
            depth_mask: true,
            depth_func: DepthFunc::Less,
            polygon_offset_fill: false,
            polygon_offset_factor: 0.0,
            polygon_offset_units: 0.0,
            stencil_test: false,
            stencil_func: StencilFunc::Always,
            stencil_ref: 0,
            stencil_func_mask: 0xff,
            stencil_write_mask: 0xff,
            stencil_sfail: StencilOp::Keep,
            stencil_dpfail: StencilOp::Keep,
            stencil_dppass: StencilOp::Keep,
            color_mask: [true, true, true, true],
            clear_rgba: [0.0, 0.0, 0.0, 1.0],
            clear_depth_val: 1.0,
            depth_near: 0.0,
            depth_far: 1.0,
            clear_stencil_val: 0,
            unpack_alignment: 1,
            pack_alignment: 4,
            shaders: BTreeMap::new(),
            programs: BTreeMap::new(),
            buffers: BTreeMap::new(),
            textures: BTreeMap::new(),
            samplers: BTreeMap::new(),
            framebuffers: BTreeMap::new(),
            renderbuffers: BTreeMap::new(),
            syncs: BTreeMap::new(),
            bound_framebuffer: None,
            bound_read_framebuffer: None,
            bound_renderbuffer: None,
            bound_program: None,
            bound_buffer: None,
            bound_element_buffer: None,
            bound_pixel_pack_buffer: None,
            bound_pixel_unpack_buffer: None,
            bound_uniform_buffer: None,
            bound_copy_read_buffer: None,
            bound_copy_write_buffer: None,
            uniform_buffer_bindings: [None; MAX_UNIFORM_BUFFER_BINDINGS],
            draw_buffers: vec![GL_COLOR_ATTACHMENT0],
            software_default_draw_color_enabled: true,
            read_buffer: GL_BACK,
            last_error: GL_NO_ERROR,
            active_texture_unit: 0,
            bound_textures: [None; MAX_TEXTURE_UNITS],
            bound_samplers: [None; MAX_TEXTURE_UNITS],
            attribs: [None; MAX_VERTEX_ATTRIBS],
            attrib_int_types: [None; MAX_VERTEX_ATTRIBS],
            window_generation: None,
            stats: DrawStats::default(),
            angle: None,
            egl: EglState::default(),
            next_id: 1,
        }
    }

    pub fn backend_kind(&self) -> RenderBackendKind {
        if self.angle.is_some() {
            RenderBackendKind::AngleD3D11
        } else {
            RenderBackendKind::Software
        }
    }

    pub fn angle_info(&self) -> Option<&AngleProbeInfo> {
        self.angle.as_ref().map(AngleBackend::info)
    }

    /// Attach a runtime-loaded host ANGLE D3D11 backend for hardware execution.
    pub fn attach_angle(&mut self, backend: AngleBackend) {
        self.angle = Some(backend);
    }

    /// Attempt to discover and attach host ANGLE D3D11; returns clean error if absent.
    pub fn try_enable_angle(&mut self) -> Result<&AngleProbeInfo, GlesError> {
        let backend = AngleBackend::load_default()?;
        self.angle = Some(backend);
        Ok(self.angle.as_ref().expect("just attached").info())
    }

    pub fn detach_angle(&mut self) -> Option<AngleBackend> {
        self.angle.take()
    }

    pub fn egl_is_initialized(&self) -> bool {
        self.egl.initialized
    }

    pub fn egl_swap_count(&self) -> u64 {
        self.egl.swap_count
    }

    fn record_egl_error(&mut self, code: u32) {
        self.egl.last_error = code;
    }

    fn check_egl_display(&mut self, display: u32, require_init: bool) -> Result<(), GlesError> {
        if self.egl.display_handle != Some(display) {
            self.record_egl_error(EGL_BAD_DISPLAY);
            return Err(GlesError::InvalidAttribSpec("invalid EGL display handle"));
        }
        if require_init && !self.egl.initialized {
            self.record_egl_error(EGL_NOT_INITIALIZED);
            return Err(GlesError::InvalidAttribSpec("EGL display not initialized"));
        }
        Ok(())
    }

    /// Dispatch a typed `EglCommand` against the context (wrapping live ANGLE D3D11 +
    /// hidden Win32 `HWND` when initialized with `use_angle = true`).
    pub fn dispatch_egl_command(
        &mut self,
        cmd: &EglCommand,
    ) -> Result<EglCommandResult, GlesError> {
        match cmd {
            EglCommand::GetDisplay { display_id } => {
                if *display_id != EGL_DEFAULT_DISPLAY {
                    self.record_egl_error(EGL_BAD_DISPLAY);
                    return Err(GlesError::InvalidAttribSpec("unsupported EGL display_id"));
                }
                let handle = *self.egl.display_handle.get_or_insert(1);
                self.record_egl_error(EGL_SUCCESS);
                Ok(EglCommandResult::Handle(handle))
            }
            EglCommand::Initialize { display, use_angle } => {
                self.check_egl_display(*display, false)?;
                if *use_angle {
                    if self.angle.is_none()
                        && let Err(e) = self.try_enable_angle()
                    {
                        self.record_egl_error(EGL_NOT_INITIALIZED);
                        return Err(e);
                    }
                    let (major, minor) = self.angle_info().map_or((1, 5), |info| info.egl_version);
                    self.egl.initialized = true;
                    self.record_egl_error(EGL_SUCCESS);
                    Ok(EglCommandResult::Version { major, minor })
                } else {
                    self.egl.initialized = true;
                    self.record_egl_error(EGL_SUCCESS);
                    Ok(EglCommandResult::Version { major: 1, minor: 5 })
                }
            }
            EglCommand::ChooseConfig {
                display,
                red,
                green,
                blue,
                alpha,
                depth,
                stencil,
            } => {
                self.check_egl_display(*display, true)?;
                if *red > 8 || *green > 8 || *blue > 8 || *alpha > 8 || *depth > 24 || *stencil > 8
                {
                    self.record_egl_error(EGL_BAD_ATTRIBUTE);
                    return Err(GlesError::InvalidAttribSpec(
                        "requested EGL config exceeds 8/8/8/8 D24S8 limits",
                    ));
                }
                let cfg = *self.egl.config_handle.get_or_insert(1);
                self.record_egl_error(EGL_SUCCESS);
                Ok(EglCommandResult::Handle(cfg))
            }
            EglCommand::CreateContext {
                display,
                config,
                client_version,
            } => {
                self.check_egl_display(*display, true)?;
                if self.egl.config_handle != Some(*config) {
                    self.record_egl_error(EGL_BAD_CONFIG);
                    return Err(GlesError::InvalidAttribSpec("invalid EGL config handle"));
                }
                if *client_version != 2 && *client_version != 3 {
                    self.record_egl_error(EGL_BAD_ATTRIBUTE);
                    return Err(GlesError::InvalidAttribSpec(
                        "EGL client_version must be 2 or 3",
                    ));
                }
                let id = self.alloc_id()?;
                self.egl.contexts.insert(id, *client_version);
                self.record_egl_error(EGL_SUCCESS);
                Ok(EglCommandResult::Handle(id))
            }
            EglCommand::CreateHiddenWindowSurface {
                display,
                config,
                width,
                height,
            } => {
                self.check_egl_display(*display, true)?;
                if self.egl.config_handle != Some(*config) {
                    self.record_egl_error(EGL_BAD_CONFIG);
                    return Err(GlesError::InvalidAttribSpec("invalid EGL config handle"));
                }
                if self.angle.is_none() {
                    self.record_egl_error(EGL_BAD_ACCESS);
                    return Err(GlesError::AngleUnavailable(
                        "hidden window surface requires ANGLE backend".to_owned(),
                    ));
                }
                if let Err(e) = validate_surface_dims(*width, *height) {
                    self.record_egl_error(EGL_BAD_ATTRIBUTE);
                    return Err(e);
                }
                let id = self.alloc_id()?;
                self.egl.surfaces.insert(
                    id,
                    EglSurfaceEntry {
                        kind: EglSurfaceKind::HiddenWindow,
                        width: *width,
                        height: *height,
                    },
                );
                self.record_egl_error(EGL_SUCCESS);
                Ok(EglCommandResult::Handle(id))
            }
            EglCommand::CreatePbufferSurface {
                display,
                config,
                width,
                height,
            } => {
                self.check_egl_display(*display, true)?;
                if self.egl.config_handle != Some(*config) {
                    self.record_egl_error(EGL_BAD_CONFIG);
                    return Err(GlesError::InvalidAttribSpec("invalid EGL config handle"));
                }
                if let Err(e) = validate_surface_dims(*width, *height) {
                    self.record_egl_error(EGL_BAD_ATTRIBUTE);
                    return Err(e);
                }
                let id = self.alloc_id()?;
                self.egl.surfaces.insert(
                    id,
                    EglSurfaceEntry {
                        kind: EglSurfaceKind::Pbuffer,
                        width: *width,
                        height: *height,
                    },
                );
                self.record_egl_error(EGL_SUCCESS);
                Ok(EglCommandResult::Handle(id))
            }
            EglCommand::MakeCurrent {
                display,
                draw_surface,
                read_surface,
                context,
            } => {
                self.check_egl_display(*display, true)?;
                if draw_surface != read_surface {
                    self.record_egl_error(EGL_BAD_CURRENT_SURFACE);
                    return Err(GlesError::InvalidAttribSpec(
                        "EGL draw_surface and read_surface must match",
                    ));
                }
                match (draw_surface, context) {
                    (None, None) => {
                        self.egl.current_surface = None;
                        self.egl.current_context = None;
                        self.surface = None;
                        self.viewport = None;
                        self.record_egl_error(EGL_SUCCESS);
                        Ok(EglCommandResult::Unit)
                    }
                    (Some(sid), Some(cid)) => {
                        let Some(entry) = self.egl.surfaces.get(sid).copied() else {
                            self.record_egl_error(EGL_BAD_SURFACE);
                            return Err(GlesError::InvalidAttribSpec("invalid EGL surface handle"));
                        };
                        if !self.egl.contexts.contains_key(cid) {
                            self.record_egl_error(EGL_BAD_CONTEXT);
                            return Err(GlesError::InvalidAttribSpec("invalid EGL context handle"));
                        }
                        match entry.kind {
                            EglSurfaceKind::HiddenWindow => {
                                if let Err(e) =
                                    self.create_hidden_window_surface(entry.width, entry.height)
                                {
                                    self.record_egl_error(EGL_BAD_ALLOC);
                                    return Err(e);
                                }
                            }
                            EglSurfaceKind::Pbuffer => {
                                if let Err(e) = self.create_surface(entry.width, entry.height) {
                                    self.record_egl_error(EGL_BAD_ALLOC);
                                    return Err(e);
                                }
                            }
                        }
                        self.egl.current_surface = Some(*sid);
                        self.egl.current_context = Some(*cid);
                        self.record_egl_error(EGL_SUCCESS);
                        Ok(EglCommandResult::Unit)
                    }
                    _ => {
                        self.record_egl_error(EGL_BAD_ACCESS);
                        Err(GlesError::InvalidAttribSpec(
                            "EGL MakeCurrent requires both surface and context or neither",
                        ))
                    }
                }
            }
            EglCommand::SwapInterval { display, interval } => {
                self.check_egl_display(*display, true)?;
                if *interval < 0 {
                    self.record_egl_error(EGL_BAD_ATTRIBUTE);
                    return Err(GlesError::InvalidAttribSpec(
                        "EGL swap interval must be >= 0",
                    ));
                }
                if self.angle.is_some()
                    && let Err(e) = self.egl_swap_interval(*interval)
                {
                    self.record_egl_error(EGL_BAD_ACCESS);
                    return Err(e);
                }
                self.record_egl_error(EGL_SUCCESS);
                Ok(EglCommandResult::Unit)
            }
            EglCommand::SwapBuffers { display, surface } => {
                self.check_egl_display(*display, true)?;
                let Some(entry) = self.egl.surfaces.get(surface).copied() else {
                    self.record_egl_error(EGL_BAD_SURFACE);
                    return Err(GlesError::InvalidAttribSpec("invalid EGL surface handle"));
                };
                if self.egl.current_surface != Some(*surface) {
                    self.record_egl_error(EGL_BAD_CURRENT_SURFACE);
                    return Err(GlesError::InvalidAttribSpec(
                        "EGL surface is not currently bound",
                    ));
                }
                if entry.kind == EglSurfaceKind::HiddenWindow
                    && self.angle.is_some()
                    && let Err(e) = self.angle_swap_buffers()
                {
                    self.record_egl_error(EGL_BAD_SURFACE);
                    return Err(e);
                }
                self.egl.swap_count = self.egl.swap_count.saturating_add(1);
                self.record_egl_error(EGL_SUCCESS);
                Ok(EglCommandResult::Unit)
            }
            EglCommand::QuerySurface {
                display,
                surface,
                attribute,
            } => {
                self.check_egl_display(*display, true)?;
                let Some(entry) = self.egl.surfaces.get(surface).copied() else {
                    self.record_egl_error(EGL_BAD_SURFACE);
                    return Err(GlesError::InvalidAttribSpec("invalid EGL surface handle"));
                };
                let val = match *attribute {
                    EGL_WIDTH => entry.width as i32,
                    EGL_HEIGHT => entry.height as i32,
                    _ => {
                        self.record_egl_error(EGL_BAD_ATTRIBUTE);
                        return Err(GlesError::InvalidAttribSpec(
                            "unsupported EGL query attribute",
                        ));
                    }
                };
                self.record_egl_error(EGL_SUCCESS);
                Ok(EglCommandResult::Int(val))
            }
            EglCommand::DestroySurface { display, surface } => {
                self.check_egl_display(*display, true)?;
                if self.egl.surfaces.remove(surface).is_none() {
                    self.record_egl_error(EGL_BAD_SURFACE);
                    return Err(GlesError::InvalidAttribSpec("invalid EGL surface handle"));
                }
                if self.egl.current_surface == Some(*surface) {
                    self.egl.current_surface = None;
                    self.surface = None;
                    self.viewport = None;
                }
                self.record_egl_error(EGL_SUCCESS);
                Ok(EglCommandResult::Unit)
            }
            EglCommand::DestroyContext { display, context } => {
                self.check_egl_display(*display, true)?;
                if self.egl.contexts.remove(context).is_none() {
                    self.record_egl_error(EGL_BAD_CONTEXT);
                    return Err(GlesError::InvalidAttribSpec("invalid EGL context handle"));
                }
                if self.egl.current_context == Some(*context) {
                    self.egl.current_context = None;
                }
                self.record_egl_error(EGL_SUCCESS);
                Ok(EglCommandResult::Unit)
            }
            EglCommand::Terminate { display } => {
                self.check_egl_display(*display, false)?;
                let _ = self.detach_angle();
                self.surface = None;
                self.viewport = None;
                self.egl.initialized = false;
                self.egl.config_handle = None;
                self.egl.contexts.clear();
                self.egl.surfaces.clear();
                self.egl.current_context = None;
                self.egl.current_surface = None;
                self.record_egl_error(EGL_SUCCESS);
                Ok(EglCommandResult::Unit)
            }
            EglCommand::GetError => {
                let err = self.egl.last_error;
                self.egl.last_error = EGL_SUCCESS;
                Ok(EglCommandResult::Error(err))
            }
            EglCommand::GetConfigAttrib {
                display,
                config,
                attribute,
            } => {
                self.check_egl_display(*display, true)?;
                if self.egl.config_handle != Some(*config) {
                    self.record_egl_error(EGL_BAD_CONFIG);
                    return Err(GlesError::InvalidAttribSpec("invalid EGL config handle"));
                }
                if let Some(angle) = self.angle.as_ref() {
                    match angle.get_config_attrib(*attribute) {
                        Ok(val) => {
                            self.record_egl_error(EGL_SUCCESS);
                            return Ok(EglCommandResult::Int(val));
                        }
                        Err(e) => {
                            self.record_egl_error(EGL_BAD_ATTRIBUTE);
                            return Err(e);
                        }
                    }
                }
                let val = match *attribute {
                    EGL_BUFFER_SIZE => 32,
                    EGL_RED_SIZE | EGL_GREEN_SIZE | EGL_BLUE_SIZE | EGL_ALPHA_SIZE => 8,
                    EGL_DEPTH_SIZE => 24,
                    EGL_STENCIL_SIZE => 8,
                    EGL_CONFIG_ID => 1,
                    EGL_NATIVE_RENDERABLE | EGL_SAMPLES | EGL_SAMPLE_BUFFERS => 0,
                    EGL_SURFACE_TYPE => 0x0005, // EGL_PBUFFER_BIT | EGL_WINDOW_BIT
                    EGL_COLOR_BUFFER_TYPE => 0x308E, // EGL_RGB_BUFFER
                    EGL_RENDERABLE_TYPE => 0x0040, // EGL_OPENGL_ES3_BIT
                    _ => {
                        self.record_egl_error(EGL_BAD_ATTRIBUTE);
                        return Err(GlesError::InvalidAttribSpec(
                            "unsupported EGL config attribute",
                        ));
                    }
                };
                self.record_egl_error(EGL_SUCCESS);
                Ok(EglCommandResult::Int(val))
            }
            EglCommand::GetCurrentContext => {
                self.record_egl_error(EGL_SUCCESS);
                Ok(EglCommandResult::OptionalHandle(self.egl.current_context))
            }
            EglCommand::GetProcAddress { name } => {
                self.record_egl_error(EGL_SUCCESS);
                Ok(EglCommandResult::Bool(egl_is_proc_supported(name)))
            }
        }
    }

    pub fn draw_stats(&self) -> DrawStats {
        self.stats
    }

    pub fn reset_draw_stats(&mut self) {
        self.stats = DrawStats::default();
    }

    fn alloc_id(&mut self) -> Result<u32, GlesError> {
        let id = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or(GlesError::ResourceLimit("handle ID space exhausted"))?;
        Ok(id)
    }

    /// Create (or replace) the active RGBA8 EGL surface (`1..=512` per side).
    pub fn create_surface(&mut self, width: u32, height: u32) -> Result<(), GlesError> {
        validate_surface_dims(width, height)?;
        let pixel_count = (width as usize) * (height as usize);
        if let Some(angle) = self.angle.as_mut() {
            angle.create_pbuffer(width, height)?;
        }
        self.surface = Some(Surface {
            width,
            height,
            pixels: vec![0u8; pixel_count * 4],
            depth: vec![1.0f32; pixel_count],
            stencil: vec![0u8; pixel_count],
        });
        self.viewport = Some(Viewport {
            x: 0,
            y: 0,
            width,
            height,
        });
        Ok(())
    }

    pub fn surface_dimensions(&self) -> Option<(u32, u32)> {
        self.surface.as_ref().map(|s| (s.width, s.height))
    }

    /// Create/resize a hidden Win32 `HWND` (`WS_POPUP`, never shown) backed by an ANGLE
    /// `eglCreateWindowSurface`. Fails closed with `GlesError::AngleUnavailable` if no
    /// ANGLE backend is attached.
    pub fn create_hidden_window_surface(
        &mut self,
        width: u32,
        height: u32,
    ) -> Result<(), GlesError> {
        validate_surface_dims(width, height)?;
        let angle = self.angle.as_mut().ok_or_else(|| {
            GlesError::AngleUnavailable("attach ANGLE backend before creating HWND surface".into())
        })?;
        angle.create_hidden_window_surface(width, height)?;
        let pixel_count = (width as usize) * (height as usize);
        self.surface = Some(Surface {
            width,
            height,
            pixels: vec![0u8; pixel_count * 4],
            depth: vec![1.0f32; pixel_count],
            stencil: vec![0u8; pixel_count],
        });
        self.viewport = Some(Viewport {
            x: 0,
            y: 0,
            width,
            height,
        });
        Ok(())
    }

    /// Call `eglSwapBuffers` on the active ANGLE hidden window surface.
    pub fn angle_swap_buffers(&mut self) -> Result<(), GlesError> {
        let angle = self.angle.as_mut().ok_or_else(|| {
            GlesError::AngleUnavailable("no ANGLE window surface active".to_owned())
        })?;
        angle.swap_buffers()
    }

    /// Returns `Some(true)` if an active ANGLE hidden Win32 `HWND` exists and is hidden.
    pub fn angle_window_is_hidden(&self) -> Option<bool> {
        self.angle.as_ref().and_then(AngleBackend::window_is_hidden)
    }

    /// Set `eglSwapInterval` on the attached ANGLE backend (`0` disables vsync wait).
    pub fn egl_swap_interval(&mut self, interval: i32) -> Result<(), GlesError> {
        if interval < 0 {
            return Err(GlesError::InvalidAttribSpec(
                "EGL swap interval must be >= 0",
            ));
        }
        let angle = self.angle.as_mut().ok_or_else(|| {
            GlesError::AngleUnavailable("no ANGLE backend attached for eglSwapInterval".to_owned())
        })?;
        angle.swap_interval(interval)
    }

    /// Create/resize an opt-in **visible** Win32 UI window (`WS_OVERLAPPEDWINDOW | WS_VISIBLE`)
    /// backed by an ANGLE `eglCreateWindowSurface`. Keeps the hidden-HWND API intact for CI/tests.
    pub fn create_visible_window_surface(
        &mut self,
        title: &str,
        width: u32,
        height: u32,
    ) -> Result<(), GlesError> {
        validate_surface_dims(width, height)?;
        let angle = self.angle.as_mut().ok_or_else(|| {
            GlesError::AngleUnavailable(
                "attach ANGLE backend before creating visible HWND surface".into(),
            )
        })?;
        let (aw, ah) = angle.create_visible_window_surface(title, width, height)?;
        let pixel_count = (aw as usize) * (ah as usize);
        self.surface = Some(Surface {
            width: aw,
            height: ah,
            pixels: vec![0u8; pixel_count * 4],
            depth: vec![1.0f32; pixel_count],
            stencil: vec![0u8; pixel_count],
        });
        self.viewport = Some(Viewport {
            x: 0,
            y: 0,
            width: aw,
            height: ah,
        });
        Ok(())
    }

    /// Non-blocking Win32 message pump (`PeekMessageW` + `TranslateMessage` + `DispatchMessageW`).
    /// Forwards close/resize/mouse/key events into `queue` and returns the number of events pumped.
    pub fn pump_window_events(&mut self, queue: &mut InputEventQueue) -> Result<usize, GlesError> {
        let Some(angle) = self.angle.as_mut() else {
            return Ok(0);
        };
        angle.pump_window_events(queue)
    }

    /// Returns `true` if the active Win32 window received `WM_CLOSE`.
    pub fn close_requested(&self) -> bool {
        self.angle
            .as_ref()
            .is_some_and(AngleBackend::close_requested)
    }

    pub fn reset_close_requested(&mut self) {
        if let Some(angle) = self.angle.as_mut() {
            angle.reset_close_requested();
        }
    }

    /// Latest client `(width, height)` reported by `WM_SIZE` (cleared after read).
    pub fn take_window_pending_size(&mut self) -> Option<(u32, u32)> {
        self.angle
            .as_mut()
            .and_then(AngleBackend::take_window_pending_size)
    }

    /// Consume any pending `WM_SIZE` event, clamp to `1..=MAX_SURFACE_DIM`, and update
    /// the active surface, `EGLSurface` (preserving visibility), and viewport.
    pub fn handle_window_resize(&mut self) -> Result<Option<(u32, u32)>, GlesError> {
        let Some((raw_w, raw_h)) = self.take_window_pending_size() else {
            return Ok(None);
        };
        let mut w = raw_w.clamp(1, MAX_SURFACE_DIM);
        let mut h = raw_h.clamp(1, MAX_SURFACE_DIM);
        if let Some(angle) = self.angle.as_mut() {
            let (aw, ah) = angle.resize_active_window_surface(w, h)?;
            w = aw;
            h = ah;
        }
        let count = (w as usize) * (h as usize);
        self.surface = Some(Surface {
            width: w,
            height: h,
            pixels: vec![0u8; count * 4],
            depth: vec![1.0f32; count],
            stencil: vec![0u8; count],
        });
        self.viewport = Some(Viewport {
            x: 0,
            y: 0,
            width: w,
            height: h,
        });
        Ok(Some((w, h)))
    }

    /// Post a raw Win32 message to the active ANGLE window (useful for headless event-pump tests).
    pub fn post_window_message(
        &self,
        msg: u32,
        wparam: usize,
        lparam: isize,
    ) -> Result<(), GlesError> {
        let angle = self.angle.as_ref().ok_or_else(|| {
            GlesError::AngleUnavailable("no ANGLE window surface active".to_owned())
        })?;
        angle.post_window_message(msg, wparam, lparam)
    }

    /// Capture the active framebuffer target and write an uncompressed 24-bit BGR BMP file.
    pub fn write_framebuffer_bmp(
        &self,
        path: &Path,
        width: u32,
        height: u32,
    ) -> Result<(), GlesError> {
        let rgba = self.read_target_rgba8_vec(width, height)?;
        let bytes = encode_framebuffer_bmp(width, height, &rgba)?;
        std::fs::write(path, bytes).map_err(|e| {
            GlesError::AngleUnavailable(format!("failed to write BMP {}: {e}", path.display()))
        })
    }

    /// Capture the active framebuffer target and write a binary P6 RGB PPM file.
    pub fn write_framebuffer_ppm(
        &self,
        path: &Path,
        width: u32,
        height: u32,
    ) -> Result<(), GlesError> {
        let rgba = self.read_target_rgba8_vec(width, height)?;
        let bytes = encode_framebuffer_ppm(width, height, &rgba)?;
        std::fs::write(path, bytes).map_err(|e| {
            GlesError::AngleUnavailable(format!("failed to write PPM {}: {e}", path.display()))
        })
    }

    fn read_target_rgba8_vec(&self, width: u32, height: u32) -> Result<Vec<u8>, GlesError> {
        let (target_w, target_h) = self.active_target_dimensions()?;
        if width != target_w || height != target_h {
            return Err(GlesError::InvalidDimensions { width, height });
        }
        if let Some(angle) = self.angle.as_ref() {
            return angle.read_pixels_rgba8_vec(width, height);
        }
        let (_, _, px) = self.snapshot_framebuffer_rgba8(self.bound_framebuffer)?;
        Ok(px)
    }

    /// Render a top-down RGBA8 UI buffer (`y=0` top, matching Android Views) onto the active
    /// surface (default framebuffer) without calling `eglSwapBuffers`, so callers may inspect
    /// pixels via `read_pixels_rgba8` / `write_framebuffer_bmp` before swapping.
    pub fn render_rgba8_frame(
        &mut self,
        rgba: &[u8],
        width: u32,
        height: u32,
    ) -> Result<(), GlesError> {
        validate_surface_dims(width, height)?;
        let expected = (width as usize) * (height as usize) * 4;
        if rgba.len() != expected {
            return Err(GlesError::InvalidDimensions { width, height });
        }
        let (surf_w, surf_h) = self.surface_dimensions().ok_or(GlesError::NoSurface)?;
        // The software overlay only draws; leave the caller's independent READ binding
        // untouched. Keep the existing combined binding path for ANGLE.
        let software_overlay = self.angle.is_none();
        let framebuffer_target = if software_overlay {
            FramebufferTarget::Draw
        } else {
            FramebufferTarget::Both
        };
        let prev_fbo = self.bound_framebuffer;
        let prev_prog = self.bound_program;
        let prev_vbo = self.bound_buffer;
        let prev_unit = self.active_texture_unit;
        let prev_tex0 = self.bound_textures[0];
        let prev_sampler0 = self.bound_samplers[0];
        let prev_vp = self.viewport;
        let prev_depth = self.depth_test;
        let prev_blend = self.blend_enabled;
        let prev_scissor = self.scissor_enabled;
        let prev_cull = self.cull_face_enabled;
        let prev_stencil = self.stencil_test;
        let prev_mask = self.color_mask;
        let prev_db = self.draw_buffers.clone();
        let prev_default_draw_color = self.software_default_draw_color_enabled;

        let vs = b"#version 300 es\nlayout(location=0) in vec2 a_pos;\nlayout(location=1) in vec2 a_uv;\nout vec2 v_uv;\nvoid main() { v_uv = a_uv; gl_Position = vec4(a_pos, 0.0, 1.0); }\n";
        let fs = b"#version 300 es\nprecision mediump float;\nuniform sampler2D u_tex;\nin vec2 v_uv;\nout vec4 o_col;\nvoid main() { o_col = texture(u_tex, v_uv); }\n";
        // Top-down RGBA8 -> flip V so row 0 lands at NDC y=+1 (top of screen).
        let quad: [f32; 24] = [
            -1.0, -1.0, 0.0, 1.0, 1.0, -1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 0.0, -1.0, -1.0, 0.0, 1.0,
            1.0, 1.0, 1.0, 0.0, -1.0, 1.0, 0.0, 0.0,
        ];
        let mut qbytes = Vec::with_capacity(quad.len() * 4);
        for f in quad {
            qbytes.extend_from_slice(&f.to_le_bytes());
        }
        let mut tmp = GuestMemory::new();
        tmp.map(0x1_0000, vs.len(), crate::guest_mem::Perms::READ, vs)?;
        tmp.map(0x1_1000, fs.len(), crate::guest_mem::Perms::READ, fs)?;
        tmp.map(
            0x2_0000,
            qbytes.len(),
            crate::guest_mem::Perms::READ,
            &qbytes,
        )?;

        // Own just the software quad's slots for this draw. In particular, its
        // pointers must not inherit an instancing divisor from the caller.
        let software_attribs = self.angle.is_none().then(|| {
            [0, 1].map(|slot| {
                (
                    self.attribs[slot].take(),
                    self.attrib_int_types[slot].take(),
                )
            })
        });

        let mut res = (|| -> Result<(), GlesError> {
            self.bind_framebuffer_target(framebuffer_target, None)?;
            self.viewport(0, 0, surf_w, surf_h)?;
            self.set_depth_test(false);
            self.set_blend_enabled(false);
            self.set_scissor_test(false);
            self.set_cull_face_enabled(false);
            self.set_stencil_test(false);
            self.set_color_mask(true, true, true, true);
            if software_overlay {
                // This helper draws to the default surface even when its caller disabled color.
                // Override only that surface's selector; don't alter the caller's FBO selector.
                self.software_default_draw_color_enabled = true;
            } else if prev_db.as_slice() == [GL_NONE] {
                self.draw_buffers(&[GL_BACK])?;
            }
            let vs_id = self.compile_shader(&tmp, ShaderKind::Vertex, 0x1_0000, vs.len())?;
            let fs_id = match self.compile_shader(&tmp, ShaderKind::Fragment, 0x1_1000, fs.len()) {
                Ok(id) => id,
                Err(e) => {
                    let _ = self.delete_shader(vs_id);
                    return Err(e);
                }
            };
            let prog = match self.create_program(vs_id, fs_id) {
                Ok(p) => p,
                Err(e) => {
                    let _ = self.delete_shader(vs_id);
                    let _ = self.delete_shader(fs_id);
                    return Err(e);
                }
            };
            let vbo = self.upload_buffer(&tmp, 0x2_0000, qbytes.len(), 16);
            // The host canvas already has the exact byte length; skip guest-memory staging.
            let tex = self.upload_rgba8_with(width, height, |dst| {
                dst.copy_from_slice(rgba);
                Ok(())
            });
            let vbo_id = vbo.as_ref().ok().copied();
            let tex_id = tex.as_ref().ok().copied();
            let inner = (|| -> Result<(), GlesError> {
                let vbo = vbo?;
                let tex = tex?;
                self.set_texture_params(
                    tex,
                    TextureParams {
                        min_filter: TextureFilter::Nearest,
                        mag_filter: TextureFilter::Nearest,
                        wrap_s: TextureWrap::ClampToEdge,
                        wrap_t: TextureWrap::ClampToEdge,
                    },
                )?;
                self.use_program(prog)?;
                self.set_uniform_1i("u_tex", 0)?;
                self.set_active_texture(0)?;
                self.bind_sampler(0, None)?;
                self.bind_texture(Some(tex))?;
                self.bind_buffer(vbo)?;
                self.vertex_attrib_pointer(0, 2, 16, 0)?;
                self.enable_vertex_attrib_array(0, true)?;
                self.vertex_attrib_pointer(1, 2, 16, 8)?;
                self.enable_vertex_attrib_array(1, true)?;
                self.draw_arrays(DrawMode::Triangles, 0, 6)
            })();
            let _ = self.enable_vertex_attrib_array(0, false);
            let _ = self.enable_vertex_attrib_array(1, false);
            if let Some(t) = tex_id {
                let _ = self.delete_texture(t);
            }
            if let Some(b) = vbo_id {
                let _ = self.delete_buffer(b);
            }
            let _ = self.delete_program(prog);
            let _ = self.delete_shader(vs_id);
            let _ = self.delete_shader(fs_id);
            inner
        })();

        // Restore after the temporary buffer deletion, which clears its slots.
        if let Some(attribs) = software_attribs {
            for (slot, (attrib, int_type)) in attribs.into_iter().enumerate() {
                self.attribs[slot] = attrib;
                self.attrib_int_types[slot] = int_type;
            }
        }

        // Restore caller state best-effort. Restore the default selector before rebinding DRAW.
        if software_overlay {
            self.software_default_draw_color_enabled = prev_default_draw_color;
        }
        let _ = self.bind_framebuffer_target(framebuffer_target, prev_fbo);
        if let Some(vp) = prev_vp {
            let _ = self.viewport(vp.x, vp.y, vp.width, vp.height);
        }
        self.set_depth_test(prev_depth);
        self.set_blend_enabled(prev_blend);
        self.set_scissor_test(prev_scissor);
        self.set_cull_face_enabled(prev_cull);
        self.set_stencil_test(prev_stencil);
        self.set_color_mask(prev_mask[0], prev_mask[1], prev_mask[2], prev_mask[3]);
        if !software_overlay && prev_db.as_slice() == [GL_NONE] {
            let _ = self.draw_buffers(&prev_db);
        }
        let _ = self.set_active_texture(0);
        let _ = self.bind_texture(prev_tex0);
        let _ = self.bind_sampler(0, prev_sampler0);
        let _ = self.set_active_texture(prev_unit);
        let _ = self.bind_buffer_target(BufferTarget::ArrayBuffer, prev_vbo);
        if let Some(p) = prev_prog
            && let Err(e) = self.use_program(p)
            && res.is_ok()
        {
            res = Err(e);
        }
        res
    }

    /// Render a top-down RGBA8 UI buffer and call `eglSwapBuffers` if an ANGLE window surface is active.
    pub fn present_rgba8_frame(
        &mut self,
        rgba: &[u8],
        width: u32,
        height: u32,
    ) -> Result<(), GlesError> {
        self.render_rgba8_frame(rgba, width, height)?;
        if self
            .angle
            .as_ref()
            .is_some_and(AngleBackend::is_window_surface)
        {
            self.angle_swap_buffers()?;
        }
        Ok(())
    }

    pub fn active_target_dimensions(&self) -> Result<(u32, u32), GlesError> {
        self.framebuffer_dims(self.bound_framebuffer)
    }

    pub fn create_renderbuffer(&mut self) -> Result<u32, GlesError> {
        if self.renderbuffers.len() >= MAX_RENDERBUFFERS {
            return Err(GlesError::ResourceLimit("renderbuffer limit exceeded"));
        }
        let id = self.alloc_id()?;
        if let Some(angle) = self.angle.as_mut() {
            angle.create_renderbuffer_for_id(id)?;
        }
        self.renderbuffers.insert(
            id,
            Renderbuffer {
                format: None,
                width: 0,
                height: 0,
                rgba8: Vec::new(),
                depth: Vec::new(),
                stencil: Vec::new(),
            },
        );
        Ok(id)
    }

    pub fn bind_renderbuffer(&mut self, renderbuffer: Option<u32>) -> Result<(), GlesError> {
        if let Some(id) = renderbuffer
            && !self.renderbuffers.contains_key(&id)
        {
            return Err(GlesError::InvalidRenderbuffer(id));
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.bind_renderbuffer_for_id(renderbuffer)?;
        }
        self.bound_renderbuffer = renderbuffer;
        Ok(())
    }

    pub fn delete_renderbuffer(&mut self, renderbuffer: u32) -> Result<(), GlesError> {
        if self.renderbuffers.remove(&renderbuffer).is_none() {
            return Err(GlesError::InvalidRenderbuffer(renderbuffer));
        }
        if self.bound_renderbuffer == Some(renderbuffer) {
            self.bound_renderbuffer = None;
            if let Some(angle) = self.angle.as_mut() {
                angle.bind_renderbuffer_for_id(None)?;
            }
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.delete_renderbuffer_for_id(renderbuffer);
        }
        Ok(())
    }

    pub fn renderbuffer_storage(
        &mut self,
        format: RenderbufferFormat,
        width: u32,
        height: u32,
    ) -> Result<(), GlesError> {
        validate_surface_dims(width, height)?;
        let rbo_id = self
            .bound_renderbuffer
            .ok_or(GlesError::InvalidRenderbuffer(0))?;
        if !self.renderbuffers.contains_key(&rbo_id) {
            return Err(GlesError::InvalidRenderbuffer(rbo_id));
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.renderbuffer_storage(format, width, height)?;
        }
        let rbo = self.renderbuffers.get_mut(&rbo_id).expect("checked");
        let count = (width as usize) * (height as usize);
        rbo.format = Some(format);
        rbo.width = width;
        rbo.height = height;
        if format.is_color() {
            rbo.rgba8 = vec![0u8; count * 4];
            rbo.depth.clear();
            rbo.stencil.clear();
        } else {
            rbo.rgba8.clear();
            rbo.depth = vec![1.0f32; count];
            rbo.stencil = if format.is_depth_stencil() {
                vec![0u8; count]
            } else {
                Vec::new()
            };
        }
        Ok(())
    }

    pub fn framebuffer_renderbuffer(
        &mut self,
        attachment: FramebufferAttachment,
        renderbuffer: Option<u32>,
    ) -> Result<(), GlesError> {
        let fbo_id = self
            .bound_framebuffer
            .ok_or(GlesError::InvalidFramebuffer(0))?;
        if !self.framebuffers.contains_key(&fbo_id) {
            return Err(GlesError::InvalidFramebuffer(fbo_id));
        }
        if let Some(rid) = renderbuffer {
            let rbo = self
                .renderbuffers
                .get(&rid)
                .ok_or(GlesError::InvalidRenderbuffer(rid))?;
            let Some(fmt) = rbo.format else {
                return Err(GlesError::FramebufferIncomplete(
                    FramebufferStatus::IncompleteAttachment,
                ));
            };
            let ok = match attachment {
                FramebufferAttachment::Color0 => fmt.is_color(),
                FramebufferAttachment::Depth => fmt.is_depth(),
                FramebufferAttachment::DepthStencil => fmt.is_depth_stencil(),
            };
            if !ok {
                return Err(GlesError::FramebufferIncomplete(
                    FramebufferStatus::IncompleteAttachment,
                ));
            }
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.framebuffer_renderbuffer(attachment, renderbuffer)?;
        }
        let fbo = self.framebuffers.get_mut(&fbo_id).expect("checked");
        match attachment {
            FramebufferAttachment::Color0 => {
                fbo.color_rbo = renderbuffer;
                if renderbuffer.is_some() {
                    fbo.color_attachment = None;
                }
            }
            FramebufferAttachment::Depth | FramebufferAttachment::DepthStencil => {
                fbo.depth_rbo = renderbuffer;
                if renderbuffer.is_some() {
                    fbo.depth_tex = None;
                }
            }
        }
        Ok(())
    }

    pub fn create_framebuffer(&mut self) -> Result<u32, GlesError> {
        if self.framebuffers.len() >= MAX_FRAMEBUFFERS {
            return Err(GlesError::ResourceLimit("framebuffer limit exceeded"));
        }
        let id = self.alloc_id()?;
        if let Some(angle) = self.angle.as_mut() {
            angle.create_framebuffer_for_id(id)?;
        }
        self.framebuffers.insert(
            id,
            Framebuffer {
                software_draw_color_enabled: true,
                color_attachment: None,
                color_rbo: None,
                depth_tex: None,
                depth_rbo: None,
                depth: Vec::new(),
                stencil: Vec::new(),
                depth_dims: (0, 0),
            },
        );
        Ok(id)
    }

    pub fn bind_framebuffer(&mut self, framebuffer: Option<u32>) -> Result<(), GlesError> {
        self.bind_framebuffer_target(FramebufferTarget::Both, framebuffer)
    }

    pub fn bind_framebuffer_target(
        &mut self,
        target: FramebufferTarget,
        framebuffer: Option<u32>,
    ) -> Result<(), GlesError> {
        if let Some(id) = framebuffer
            && !self.framebuffers.contains_key(&id)
        {
            return Err(GlesError::InvalidFramebuffer(id));
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.bind_framebuffer_target_for_id(target, framebuffer)?;
        }
        match target {
            FramebufferTarget::Both => {
                self.bound_framebuffer = framebuffer;
                self.bound_read_framebuffer = framebuffer;
            }
            FramebufferTarget::Draw => self.bound_framebuffer = framebuffer,
            FramebufferTarget::Read => self.bound_read_framebuffer = framebuffer,
        }
        Ok(())
    }

    pub fn delete_framebuffer(&mut self, framebuffer: u32) -> Result<(), GlesError> {
        if self.framebuffers.remove(&framebuffer).is_none() {
            return Err(GlesError::InvalidFramebuffer(framebuffer));
        }
        if self.bound_framebuffer == Some(framebuffer) {
            self.bound_framebuffer = None;
            if let Some(angle) = self.angle.as_mut() {
                angle.bind_framebuffer_target_for_id(FramebufferTarget::Draw, None)?;
            }
        }
        if self.bound_read_framebuffer == Some(framebuffer) {
            self.bound_read_framebuffer = None;
            if let Some(angle) = self.angle.as_mut() {
                angle.bind_framebuffer_target_for_id(FramebufferTarget::Read, None)?;
            }
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.delete_framebuffer_for_id(framebuffer);
        }
        Ok(())
    }

    fn framebuffer_dims(&self, fbo_opt: Option<u32>) -> Result<(u32, u32), GlesError> {
        if let Some(fbo_id) = fbo_opt {
            let fbo = self
                .framebuffers
                .get(&fbo_id)
                .ok_or(GlesError::InvalidFramebuffer(fbo_id))?;
            if let Some(tex_id) = fbo.color_attachment {
                let tex = self
                    .textures
                    .get(&tex_id)
                    .ok_or(GlesError::FramebufferIncomplete(
                        FramebufferStatus::IncompleteAttachment,
                    ))?;
                return Ok((tex.width, tex.height));
            }
            if let Some(rbo_id) = fbo.color_rbo {
                let rbo =
                    self.renderbuffers
                        .get(&rbo_id)
                        .ok_or(GlesError::FramebufferIncomplete(
                            FramebufferStatus::IncompleteAttachment,
                        ))?;
                if rbo.width == 0 || rbo.height == 0 {
                    return Err(GlesError::FramebufferIncomplete(
                        FramebufferStatus::IncompleteAttachment,
                    ));
                }
                return Ok((rbo.width, rbo.height));
            }
            if let Some(tex_id) = fbo.depth_tex {
                let tex = self
                    .textures
                    .get(&tex_id)
                    .ok_or(GlesError::FramebufferIncomplete(
                        FramebufferStatus::IncompleteAttachment,
                    ))?;
                if tex.depth_data.is_none() || tex.width == 0 || tex.height == 0 {
                    return Err(GlesError::FramebufferIncomplete(
                        FramebufferStatus::IncompleteAttachment,
                    ));
                }
                return Ok((tex.width, tex.height));
            }
            Err(GlesError::FramebufferIncomplete(
                FramebufferStatus::IncompleteMissingAttachment,
            ))
        } else {
            self.surface
                .as_ref()
                .map(|s| (s.width, s.height))
                .ok_or(GlesError::NoSurface)
        }
    }

    fn snapshot_framebuffer_rgba8(
        &self,
        fbo_opt: Option<u32>,
    ) -> Result<(u32, u32, Vec<u8>), GlesError> {
        if let Some(fbo_id) = fbo_opt {
            let fbo = self
                .framebuffers
                .get(&fbo_id)
                .ok_or(GlesError::InvalidFramebuffer(fbo_id))?;
            if let Some(tex_id) = fbo.color_attachment {
                let tex = self
                    .textures
                    .get(&tex_id)
                    .ok_or(GlesError::FramebufferIncomplete(
                        FramebufferStatus::IncompleteAttachment,
                    ))?;
                return Ok((tex.width, tex.height, tex.rgba8.clone()));
            }
            if let Some(rbo_id) = fbo.color_rbo {
                let rbo =
                    self.renderbuffers
                        .get(&rbo_id)
                        .ok_or(GlesError::FramebufferIncomplete(
                            FramebufferStatus::IncompleteAttachment,
                        ))?;
                return Ok((rbo.width, rbo.height, rbo.rgba8.clone()));
            }
            Err(GlesError::FramebufferIncomplete(
                FramebufferStatus::IncompleteMissingAttachment,
            ))
        } else {
            let surf = self.surface.as_ref().ok_or(GlesError::NoSurface)?;
            Ok((surf.width, surf.height, surf.pixels.clone()))
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn blit_framebuffer(
        &mut self,
        src_x0: u32,
        src_y0: u32,
        src_x1: u32,
        src_y1: u32,
        dst_x0: u32,
        dst_y0: u32,
        dst_x1: u32,
        dst_y1: u32,
        filter: TextureFilter,
    ) -> Result<(), GlesError> {
        if self.bound_read_framebuffer == self.bound_framebuffer {
            return Err(GlesError::FramebufferIncomplete(
                FramebufferStatus::IncompleteAttachment,
            ));
        }
        let (src_w, src_h, src_px) =
            self.snapshot_framebuffer_rgba8(self.bound_read_framebuffer)?;
        let (dst_w, dst_h) = self.framebuffer_dims(self.bound_framebuffer)?;
        if src_x1 <= src_x0 || src_y1 <= src_y0 || src_x1 > src_w || src_y1 > src_h {
            return Err(GlesError::InvalidDimensions {
                width: src_x1.saturating_sub(src_x0),
                height: src_y1.saturating_sub(src_y0),
            });
        }
        if dst_x1 <= dst_x0 || dst_y1 <= dst_y0 || dst_x1 > dst_w || dst_y1 > dst_h {
            return Err(GlesError::InvalidDimensions {
                width: dst_x1.saturating_sub(dst_x0),
                height: dst_y1.saturating_sub(dst_y0),
            });
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.blit_framebuffer(
                src_x0, src_y0, src_x1, src_y1, dst_x0, dst_y0, dst_x1, dst_y1, filter,
            )?;
        }
        let (mut dst_surf, fbo_pair) = self.take_active_target_surface()?;
        // The sole software DRAW output may be disabled. Keep all preceding
        // validation and the native blit intact, and restore the acquired target.
        if self.angle.is_none() && !self.draw_color_enabled() {
            self.restore_active_target_surface(dst_surf, fbo_pair);
            return Ok(());
        }
        let src_rect_w = (src_x1 - src_x0) as f32;
        let src_rect_h = (src_y1 - src_y0) as f32;
        let dst_rect_w = (dst_x1 - dst_x0) as f32;
        let dst_rect_h = (dst_y1 - dst_y0) as f32;
        let fetch = |x: i32, y: i32| -> [f32; 4] {
            let cx = x.clamp(src_x0 as i32, src_x1 as i32 - 1) as usize;
            let cy = y.clamp(src_y0 as i32, src_y1 as i32 - 1) as usize;
            let off = (cy * src_w as usize + cx) * 4;
            [
                f32::from(src_px[off]),
                f32::from(src_px[off + 1]),
                f32::from(src_px[off + 2]),
                f32::from(src_px[off + 3]),
            ]
        };
        // Clip destination writes, keeping source sampling relative to the original rectangle.
        let (copy_x0, copy_y0, copy_x1, copy_y1) =
            match self.scissor.filter(|_| self.scissor_enabled) {
                Some(scissor) => (
                    dst_x0.max(scissor.x),
                    dst_y0.max(scissor.y),
                    dst_x1.min(scissor.x + scissor.width),
                    dst_y1.min(scissor.y + scissor.height),
                ),
                None => (dst_x0, dst_y0, dst_x1, dst_y1),
            };
        for dy in copy_y0..copy_y1 {
            let sy_f = src_y0 as f32 + ((dy - dst_y0) as f32 + 0.5) / dst_rect_h * src_rect_h;
            for dx in copy_x0..copy_x1 {
                let sx_f = src_x0 as f32 + ((dx - dst_x0) as f32 + 0.5) / dst_rect_w * src_rect_w;
                let dst_off = ((dy as usize) * (dst_surf.width as usize) + (dx as usize)) * 4;
                match filter {
                    TextureFilter::Nearest => {
                        let px = fetch(sx_f.floor() as i32, sy_f.floor() as i32);
                        for c in 0..4 {
                            dst_surf.pixels[dst_off + c] = px[c].round().clamp(0.0, 255.0) as u8;
                        }
                    }
                    TextureFilter::Linear => {
                        let fx = sx_f - 0.5;
                        let fy = sy_f - 0.5;
                        let x0 = fx.floor() as i32;
                        let y0 = fy.floor() as i32;
                        let tx = fx - x0 as f32;
                        let ty = fy - y0 as f32;
                        let c00 = fetch(x0, y0);
                        let c10 = fetch(x0 + 1, y0);
                        let c01 = fetch(x0, y0 + 1);
                        let c11 = fetch(x0 + 1, y0 + 1);
                        for c in 0..4 {
                            let top = c00[c] + (c10[c] - c00[c]) * tx;
                            let bot = c01[c] + (c11[c] - c01[c]) * tx;
                            let v = top + (bot - top) * ty;
                            dst_surf.pixels[dst_off + c] = v.round().clamp(0.0, 255.0) as u8;
                        }
                    }
                }
            }
        }
        self.restore_active_target_surface(dst_surf, fbo_pair);
        Ok(())
    }

    pub fn framebuffer_texture_2d(&mut self, texture: Option<u32>) -> Result<(), GlesError> {
        self.framebuffer_texture_2d_attachment(FramebufferAttachment::Color0, texture)
    }

    pub fn framebuffer_texture_2d_attachment(
        &mut self,
        attachment: FramebufferAttachment,
        texture: Option<u32>,
    ) -> Result<(), GlesError> {
        let fbo_id = self
            .bound_framebuffer
            .ok_or(GlesError::InvalidFramebuffer(0))?;
        if !self.framebuffers.contains_key(&fbo_id) {
            return Err(GlesError::InvalidFramebuffer(fbo_id));
        }
        let dims = if let Some(tid) = texture {
            let tex = self
                .textures
                .get(&tid)
                .ok_or(GlesError::InvalidTexture(tid))?;
            let is_depth = tex.depth_data.is_some();
            let valid = match attachment {
                FramebufferAttachment::Color0 => !is_depth,
                FramebufferAttachment::Depth => is_depth,
                FramebufferAttachment::DepthStencil => false,
            };
            if !valid {
                return Err(GlesError::FramebufferIncomplete(
                    FramebufferStatus::IncompleteAttachment,
                ));
            }
            Some((tex.width, tex.height))
        } else {
            if matches!(attachment, FramebufferAttachment::DepthStencil) {
                return Err(GlesError::FramebufferIncomplete(
                    FramebufferStatus::IncompleteAttachment,
                ));
            }
            None
        };
        if let Some(angle) = self.angle.as_mut() {
            angle.framebuffer_texture_2d_attachment(attachment, texture)?;
        }
        let fbo = self.framebuffers.get_mut(&fbo_id).expect("checked");
        match attachment {
            FramebufferAttachment::Color0 => {
                fbo.color_attachment = texture;
                if texture.is_some() {
                    fbo.color_rbo = None;
                }
                if let Some((w, h)) = dims {
                    if fbo.depth_dims != (w, h) {
                        fbo.depth = vec![1.0f32; (w as usize) * (h as usize)];
                        fbo.depth_dims = (w, h);
                    }
                } else {
                    fbo.depth.clear();
                    fbo.depth_dims = (0, 0);
                }
            }
            FramebufferAttachment::Depth => {
                fbo.depth_tex = texture;
                if texture.is_some() {
                    fbo.depth_rbo = None;
                }
            }
            FramebufferAttachment::DepthStencil => unreachable!("rejected above"),
        }
        Ok(())
    }

    pub fn check_framebuffer_status(&self) -> Result<FramebufferStatus, GlesError> {
        let Some(fbo_id) = self.bound_framebuffer else {
            return Ok(FramebufferStatus::Complete);
        };
        let fbo = self
            .framebuffers
            .get(&fbo_id)
            .ok_or(GlesError::InvalidFramebuffer(fbo_id))?;
        let color_dims = if let Some(tex_id) = fbo.color_attachment {
            let Some(tex) = self.textures.get(&tex_id) else {
                return Ok(FramebufferStatus::IncompleteAttachment);
            };
            if tex.depth_data.is_some() || tex.width == 0 || tex.height == 0 {
                return Ok(FramebufferStatus::IncompleteAttachment);
            }
            Some((tex.width, tex.height))
        } else if let Some(rbo_id) = fbo.color_rbo {
            let Some(rbo) = self.renderbuffers.get(&rbo_id) else {
                return Ok(FramebufferStatus::IncompleteAttachment);
            };
            if rbo.width == 0 || rbo.height == 0 {
                return Ok(FramebufferStatus::IncompleteAttachment);
            }
            Some((rbo.width, rbo.height))
        } else {
            None
        };
        let depth_dims = if let Some(dtex_id) = fbo.depth_tex {
            let Some(dtex) = self.textures.get(&dtex_id) else {
                return Ok(FramebufferStatus::IncompleteAttachment);
            };
            if dtex.depth_data.is_none() || dtex.width == 0 || dtex.height == 0 {
                return Ok(FramebufferStatus::IncompleteAttachment);
            }
            Some((dtex.width, dtex.height))
        } else if let Some(depth_rbo_id) = fbo.depth_rbo {
            let Some(drbo) = self.renderbuffers.get(&depth_rbo_id) else {
                return Ok(FramebufferStatus::IncompleteAttachment);
            };
            if drbo.width == 0 || drbo.height == 0 {
                return Ok(FramebufferStatus::IncompleteAttachment);
            }
            Some((drbo.width, drbo.height))
        } else {
            None
        };
        match (color_dims, depth_dims) {
            (None, None) => return Ok(FramebufferStatus::IncompleteMissingAttachment),
            (Some(cd), Some(dd)) if cd != dd => {
                return Ok(FramebufferStatus::IncompleteAttachment);
            }
            _ => {}
        }
        if let Some(angle) = self.angle.as_ref() {
            let status = angle.check_framebuffer_status()?;
            return Ok(status);
        }
        Ok(FramebufferStatus::Complete)
    }

    pub fn bound_texture_on_unit(&self, unit: u32) -> Result<Option<u32>, GlesError> {
        if unit as usize >= MAX_TEXTURE_UNITS {
            return Err(GlesError::InvalidTextureUnit(unit));
        }
        Ok(self.bound_textures[unit as usize])
    }

    /// Attach an `ANativeWindow`, resizing/creating the EGL surface to match it.
    pub fn attach_native_window(&mut self, window: &ANativeWindow) -> Result<(), GlesError> {
        match window.state() {
            SurfaceState::Destroyed => return Err(GlesError::InvalidWindowState("destroyed")),
            SurfaceState::Paused => return Err(GlesError::InvalidWindowState("paused")),
            SurfaceState::Created | SurfaceState::Active => {}
        }
        self.create_surface(window.width(), window.height())?;
        self.window_generation = Some(window.generation());
        Ok(())
    }

    /// Re-sync the GLES surface with an `ANativeWindow` after resize/resume.
    /// Returns `Ok(true)` if the surface was recreated.
    pub fn sync_native_window(&mut self, window: &ANativeWindow) -> Result<bool, GlesError> {
        match window.state() {
            SurfaceState::Destroyed => return Err(GlesError::InvalidWindowState("destroyed")),
            SurfaceState::Paused => return Err(GlesError::InvalidWindowState("paused")),
            SurfaceState::Created | SurfaceState::Active => {}
        }
        let needs_resize = self.window_generation != Some(window.generation())
            || self.surface_dimensions() != Some((window.width(), window.height()));
        if needs_resize {
            self.create_surface(window.width(), window.height())?;
            self.window_generation = Some(window.generation());
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Swap the current framebuffer into `window` via `lock`/`unlock_and_post`.
    pub fn swap_buffers(&self, window: &mut ANativeWindow) -> Result<u64, GlesError> {
        let surf = self.surface.as_ref().ok_or(GlesError::NoSurface)?;
        if window.width() != surf.width || window.height() != surf.height {
            return Err(GlesError::WindowSizeMismatch {
                window: (window.width(), window.height()),
                surface: (surf.width, surf.height),
            });
        }
        let (desc, dst) = window.lock()?;
        match desc.format {
            SurfaceFormat::Rgba8888 => dst.copy_from_slice(&surf.pixels),
            SurfaceFormat::Rgbx8888 => {
                dst.copy_from_slice(&surf.pixels);
                for px in dst.chunks_exact_mut(4) {
                    px[3] = 255;
                }
            }
            SurfaceFormat::Rgb565 => {
                for (src_px, dst_px) in surf.pixels.chunks_exact(4).zip(dst.chunks_exact_mut(2)) {
                    let r = (u16::from(src_px[0]) >> 3) & 0x1f;
                    let g = (u16::from(src_px[1]) >> 2) & 0x3f;
                    let b = (u16::from(src_px[2]) >> 3) & 0x1f;
                    let packed = (r << 11) | (g << 5) | b;
                    dst_px.copy_from_slice(&packed.to_le_bytes());
                }
            }
        }
        window.unlock_and_post()
    }

    /// Set active viewport rectangle inside the current render target (surface or bound FBO).
    pub fn viewport(&mut self, x: u32, y: u32, width: u32, height: u32) -> Result<(), GlesError> {
        let (target_w, target_h) = self.active_target_dimensions()?;
        let Some(x_end) = x.checked_add(width) else {
            return Err(GlesError::InvalidViewport { width, height });
        };
        let Some(y_end) = y.checked_add(height) else {
            return Err(GlesError::InvalidViewport { width, height });
        };
        if width == 0 || height == 0 || x_end > target_w || y_end > target_h {
            return Err(GlesError::InvalidViewport { width, height });
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.viewport(x, y, width, height)?;
        }
        self.viewport = Some(Viewport {
            x,
            y,
            width,
            height,
        });
        Ok(())
    }

    pub fn scissor(&mut self, x: u32, y: u32, width: u32, height: u32) -> Result<(), GlesError> {
        let (target_w, target_h) = self.active_target_dimensions()?;
        let Some(x_end) = x.checked_add(width) else {
            return Err(GlesError::InvalidViewport { width, height });
        };
        let Some(y_end) = y.checked_add(height) else {
            return Err(GlesError::InvalidViewport { width, height });
        };
        if width == 0 || height == 0 || x_end > target_w || y_end > target_h {
            return Err(GlesError::InvalidViewport { width, height });
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.scissor(x, y, width, height)?;
        }
        self.scissor = Some(Viewport {
            x,
            y,
            width,
            height,
        });
        Ok(())
    }

    pub fn set_scissor_test(&mut self, enabled: bool) {
        self.scissor_enabled = enabled;
        if let Some(angle) = self.angle.as_mut() {
            angle.set_scissor_test(enabled);
        }
    }

    pub fn set_blend_enabled(&mut self, enabled: bool) {
        self.blend_enabled = enabled;
        if let Some(angle) = self.angle.as_mut() {
            angle.set_blend_enabled(enabled);
        }
    }

    pub fn set_blend_func(&mut self, src: BlendFactor, dst: BlendFactor) {
        self.blend_func_separate(src, dst, src, dst);
    }

    pub fn blend_func_separate(
        &mut self,
        src_rgb: BlendFactor,
        dst_rgb: BlendFactor,
        src_alpha: BlendFactor,
        dst_alpha: BlendFactor,
    ) {
        self.blend_src_rgb = src_rgb;
        self.blend_dst_rgb = dst_rgb;
        self.blend_src_alpha = src_alpha;
        self.blend_dst_alpha = dst_alpha;
        if let Some(angle) = self.angle.as_mut() {
            angle.blend_func_separate(src_rgb, dst_rgb, src_alpha, dst_alpha);
        }
    }

    pub fn set_cull_face_enabled(&mut self, enabled: bool) {
        self.cull_face_enabled = enabled;
        if let Some(angle) = self.angle.as_mut() {
            angle.set_cull_face_enabled(enabled);
        }
    }

    pub fn cull_face(&mut self, mode: CullMode) {
        self.cull_mode = mode;
        if let Some(angle) = self.angle.as_mut() {
            angle.cull_face(mode);
        }
    }

    pub fn front_face(&mut self, winding: FrontFace) {
        self.front_face = winding;
        if let Some(angle) = self.angle.as_mut() {
            angle.front_face(winding);
        }
    }

    pub fn set_depth_test(&mut self, enabled: bool) {
        self.depth_test = enabled;
        if let Some(angle) = self.angle.as_mut() {
            angle.set_depth_test(enabled);
        }
    }

    pub fn set_depth_mask(&mut self, write: bool) {
        self.depth_mask = write;
        if let Some(angle) = self.angle.as_mut() {
            angle.set_depth_mask(write);
        }
    }

    pub fn set_depth_func(&mut self, func: DepthFunc) {
        self.depth_func = func;
        if let Some(angle) = self.angle.as_mut() {
            angle.set_depth_func(func);
        }
    }

    pub fn depth_range_f(&mut self, near: f32, far: f32) -> Result<(), GlesError> {
        if !near.is_finite() || !far.is_finite() {
            return Err(GlesError::InvalidAttribSpec(
                "depth_range_f bounds must be finite",
            ));
        }
        let n = clamp01(near);
        let f = clamp01(far);
        self.depth_near = n;
        self.depth_far = f;
        if let Some(angle) = self.angle.as_mut() {
            angle.depth_range_f(n, f);
        }
        Ok(())
    }

    pub fn polygon_offset(&mut self, factor: f32, units: f32) -> Result<(), GlesError> {
        if !factor.is_finite() || !units.is_finite() {
            return Err(GlesError::InvalidAttribSpec(
                "polygon_offset parameters must be finite",
            ));
        }
        self.polygon_offset_factor = factor;
        self.polygon_offset_units = units;
        if let Some(angle) = self.angle.as_mut() {
            angle.polygon_offset(factor, units);
        }
        Ok(())
    }

    pub fn set_polygon_offset_fill(&mut self, enabled: bool) {
        self.polygon_offset_fill = enabled;
        if let Some(angle) = self.angle.as_mut() {
            angle.set_polygon_offset_fill(enabled);
        }
    }

    pub fn set_stencil_test(&mut self, enabled: bool) {
        self.stencil_test = enabled;
        if let Some(angle) = self.angle.as_mut() {
            angle.set_stencil_test(enabled);
        }
    }

    pub fn stencil_func(&mut self, func: StencilFunc, reference: i32, mask: u32) {
        let clamped_ref = reference.clamp(0, 255) as u8;
        let masked = (mask & 0xff) as u8;
        self.stencil_func = func;
        self.stencil_ref = clamped_ref;
        self.stencil_func_mask = masked;
        if let Some(angle) = self.angle.as_mut() {
            angle.stencil_func(func, i32::from(clamped_ref), u32::from(masked));
        }
    }

    pub fn stencil_op(&mut self, sfail: StencilOp, dpfail: StencilOp, dppass: StencilOp) {
        self.stencil_sfail = sfail;
        self.stencil_dpfail = dpfail;
        self.stencil_dppass = dppass;
        if let Some(angle) = self.angle.as_mut() {
            angle.stencil_op(sfail, dpfail, dppass);
        }
    }

    pub fn stencil_mask(&mut self, mask: u32) {
        let masked = (mask & 0xff) as u8;
        self.stencil_write_mask = masked;
        if let Some(angle) = self.angle.as_mut() {
            angle.stencil_mask(u32::from(masked));
        }
    }

    pub fn clear_stencil(&mut self, s: i32) {
        let clamped = s.clamp(0, 255) as u8;
        self.clear_stencil_val = clamped;
        if let Some(angle) = self.angle.as_mut() {
            angle.clear_stencil(i32::from(clamped));
        }
    }

    pub fn pixel_store_unpack_alignment(&mut self, alignment: u32) -> Result<(), GlesError> {
        if !matches!(alignment, 1 | 2 | 4 | 8) {
            return Err(GlesError::InvalidAttribSpec(
                "unpack alignment must be 1, 2, 4, or 8",
            ));
        }
        self.unpack_alignment = alignment;
        Ok(())
    }

    pub fn pixel_store_i(&mut self, pname: u32, param: i32) -> Result<(), GlesError> {
        if !matches!(param, 1 | 2 | 4 | 8) {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidAttribSpec(
                "pixel store alignment must be 1, 2, 4, or 8",
            ));
        }
        match pname {
            GL_UNPACK_ALIGNMENT => self.unpack_alignment = param as u32,
            GL_PACK_ALIGNMENT => self.pack_alignment = param as u32,
            _ => {
                self.record_error(GL_INVALID_ENUM);
                return Err(GlesError::InvalidAttribSpec(
                    "unsupported pixel_store_i pname",
                ));
            }
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.pixel_store_i(pname, param)?;
        }
        Ok(())
    }

    pub fn active_texture(&mut self, unit: u32) -> Result<(), GlesError> {
        self.set_active_texture(unit)
    }

    pub fn gen_sampler(&mut self) -> Result<u32, GlesError> {
        if self.samplers.len() >= MAX_SAMPLERS {
            return Err(GlesError::ResourceLimit("sampler limit exceeded"));
        }
        let id = self.alloc_id()?;
        if let Some(angle) = self.angle.as_mut() {
            angle.gen_sampler_for_id(id)?;
        }
        self.samplers.insert(id, TextureParams::default());
        Ok(id)
    }

    pub fn delete_sampler(&mut self, sampler: u32) -> Result<(), GlesError> {
        if self.samplers.remove(&sampler).is_none() {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidAttribSpec("unknown sampler handle"));
        }
        for slot in &mut self.bound_samplers {
            if *slot == Some(sampler) {
                *slot = None;
            }
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.delete_sampler_for_id(sampler);
        }
        Ok(())
    }

    pub fn bind_sampler(&mut self, unit: u32, sampler: Option<u32>) -> Result<(), GlesError> {
        if unit as usize >= MAX_TEXTURE_UNITS {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidTextureUnit(unit));
        }
        if let Some(sid) = sampler
            && !self.samplers.contains_key(&sid)
        {
            self.record_error(GL_INVALID_OPERATION);
            return Err(GlesError::InvalidAttribSpec("unknown sampler handle"));
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.bind_sampler(unit, sampler)?;
        }
        self.bound_samplers[unit as usize] = sampler;
        Ok(())
    }

    pub fn sampler_parameter_i(
        &mut self,
        sampler: u32,
        pname: u32,
        value: i32,
    ) -> Result<(), GlesError> {
        if !self.samplers.contains_key(&sampler) {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidAttribSpec("unknown sampler handle"));
        }
        let val_u32 = value as u32;
        let parse_filter = |v: u32| -> Result<TextureFilter, GlesError> {
            match v {
                0x2600 => Ok(TextureFilter::Nearest),
                0x2601 => Ok(TextureFilter::Linear),
                _ => Err(GlesError::InvalidAttribSpec("unsupported sampler filter")),
            }
        };
        let parse_wrap = |v: u32| -> Result<TextureWrap, GlesError> {
            match v {
                0x2901 => Ok(TextureWrap::Repeat),
                0x812F => Ok(TextureWrap::ClampToEdge),
                _ => Err(GlesError::InvalidAttribSpec("unsupported sampler wrap")),
            }
        };
        let mut next = *self.samplers.get(&sampler).expect("checked");
        match pname {
            GL_TEXTURE_MIN_FILTER => match parse_filter(val_u32) {
                Ok(f) => next.min_filter = f,
                Err(e) => {
                    self.record_error(GL_INVALID_ENUM);
                    return Err(e);
                }
            },
            GL_TEXTURE_MAG_FILTER => match parse_filter(val_u32) {
                Ok(f) => next.mag_filter = f,
                Err(e) => {
                    self.record_error(GL_INVALID_ENUM);
                    return Err(e);
                }
            },
            GL_TEXTURE_WRAP_S => match parse_wrap(val_u32) {
                Ok(w) => next.wrap_s = w,
                Err(e) => {
                    self.record_error(GL_INVALID_ENUM);
                    return Err(e);
                }
            },
            GL_TEXTURE_WRAP_T => match parse_wrap(val_u32) {
                Ok(w) => next.wrap_t = w,
                Err(e) => {
                    self.record_error(GL_INVALID_ENUM);
                    return Err(e);
                }
            },
            _ => {
                self.record_error(GL_INVALID_ENUM);
                return Err(GlesError::InvalidAttribSpec(
                    "unsupported sampler_parameter_i pname",
                ));
            }
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.sampler_parameter_i(sampler, pname, value)?;
        }
        self.samplers.insert(sampler, next);
        Ok(())
    }

    pub fn tex_parameter_f(
        &mut self,
        texture: u32,
        pname: u32,
        value: f32,
    ) -> Result<(), GlesError> {
        if !self.textures.contains_key(&texture) {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidTexture(texture));
        }
        if !value.is_finite() {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidAttribSpec(
                "tex_parameter_f value must be finite",
            ));
        }
        if !matches!(pname, GL_TEXTURE_MIN_LOD | GL_TEXTURE_MAX_LOD) {
            self.record_error(GL_INVALID_ENUM);
            return Err(GlesError::InvalidAttribSpec(
                "unsupported tex_parameter_f pname",
            ));
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.tex_parameter_f_for_id(texture, pname, value)?;
        }
        let tex = self.textures.get_mut(&texture).expect("checked");
        tex.lod_bounds[usize::from(pname == GL_TEXTURE_MAX_LOD)] = value;
        Ok(())
    }

    pub fn get_string_i(&mut self, name: u32, index: u32) -> Result<String, GlesError> {
        if name != GL_EXTENSIONS {
            self.record_error(GL_INVALID_ENUM);
            return Err(GlesError::InvalidAttribSpec(
                "get_string_i supports GL_EXTENSIONS only",
            ));
        }
        if let Some(angle) = self.angle.as_ref() {
            return angle.get_string_i(name, index);
        }
        self.record_error(GL_INVALID_VALUE);
        Err(GlesError::InvalidAttribSpec(
            "extension index out of bounds for software backend",
        ))
    }

    pub fn read_buffer(&mut self, mode: u32) -> Result<(), GlesError> {
        if !matches!(mode, GL_NONE | GL_BACK | GL_COLOR_ATTACHMENT0) {
            self.record_error(GL_INVALID_ENUM);
            return Err(GlesError::InvalidAttribSpec("unsupported read_buffer enum"));
        }
        if (self.bound_read_framebuffer.is_none() && mode == GL_COLOR_ATTACHMENT0)
            || (self.bound_read_framebuffer.is_some() && mode == GL_BACK)
        {
            self.record_error(GL_INVALID_OPERATION);
            return Err(GlesError::InvalidAttribSpec(
                "read_buffer enum invalid for active read framebuffer",
            ));
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.read_buffer(mode)?;
        }
        self.read_buffer = mode;
        Ok(())
    }

    /// Upload a `1..=512` x `1..=512` packed 1/2/3-channel UNORM8 texture from `GuestMemory`,
    /// honoring `pixel_store_unpack_alignment`, stored as RGBA8 (`G/B=0`, `A=255` as appropriate).
    fn upload_packed_texture_u8(
        &mut self,
        mem: &GuestMemory,
        addr: u64,
        width: u32,
        height: u32,
        channels: usize,
    ) -> Result<u32, GlesError> {
        if self.textures.len() >= MAX_TEXTURES {
            return Err(GlesError::ResourceLimit("texture limit exceeded"));
        }
        if width == 0 || height == 0 || width > MAX_SURFACE_DIM || height > MAX_SURFACE_DIM {
            return Err(GlesError::InvalidDimensions { width, height });
        }
        let unpadded_row = (width as usize) * channels;
        let align = self.unpack_alignment as usize;
        let row_stride = unpadded_row.div_ceil(align) * align;
        let src_len = row_stride
            .checked_mul(height as usize - 1)
            .and_then(|v| v.checked_add(unpadded_row))
            .ok_or(GlesError::InvalidDimensions { width, height })?;
        let mut src = vec![0u8; src_len];
        mem.read(addr, &mut src)?;
        let mut rgba8 = vec![0u8; (width as usize) * (height as usize) * 4];
        for y in 0..height as usize {
            let row_off = y * row_stride;
            for x in 0..width as usize {
                let s = row_off + x * channels;
                let d = (y * width as usize + x) * 4;
                rgba8[d] = src[s];
                rgba8[d + 1] = if channels >= 2 { src[s + 1] } else { 0 };
                rgba8[d + 2] = if channels >= 3 { src[s + 2] } else { 0 };
                rgba8[d + 3] = 255;
            }
        }
        let id = self.alloc_id()?;
        let params = TextureParams::default();
        if let Some(angle) = self.angle.as_mut() {
            angle.upload_texture_for_id(id, width, height, &rgba8, params)?;
        }
        self.textures.insert(
            id,
            Texture {
                width,
                height,
                rgba8,
                depth_data: None,
                mipmaps: Vec::new(),
                immutable_levels: 0,
                lod_bounds: DEFAULT_TEXTURE_LOD_BOUNDS,
                params,
            },
        );
        Ok(id)
    }

    /// Upload a `1..=512` x `1..=512` RGB8 texture from `GuestMemory`, honoring
    /// `pixel_store_unpack_alignment`, and storing tightly packed RGBA8 (`alpha = 255`).
    pub fn tex_image_2d_rgb8(
        &mut self,
        mem: &GuestMemory,
        addr: u64,
        width: u32,
        height: u32,
    ) -> Result<u32, GlesError> {
        self.upload_packed_texture_u8(mem, addr, width, height, 3)
    }

    /// Upload a `1..=512` x `1..=512` R8 texture from `GuestMemory` as `(R, 0, 0, 255)`.
    pub fn tex_image_2d_r8(
        &mut self,
        mem: &GuestMemory,
        addr: u64,
        width: u32,
        height: u32,
    ) -> Result<u32, GlesError> {
        self.upload_packed_texture_u8(mem, addr, width, height, 1)
    }

    /// Upload a `1..=512` x `1..=512` RG8 texture from `GuestMemory` as `(R, G, 0, 255)`.
    pub fn tex_image_2d_rg8(
        &mut self,
        mem: &GuestMemory,
        addr: u64,
        width: u32,
        height: u32,
    ) -> Result<u32, GlesError> {
        self.upload_packed_texture_u8(mem, addr, width, height, 2)
    }

    /// Allocate a `1..=512` x `1..=512` `DEPTH_COMPONENT16` texture for FBO depth attachment/sampling.
    pub fn tex_image_2d_depth16(&mut self, width: u32, height: u32) -> Result<u32, GlesError> {
        self.create_depth_texture(width, height, false)
    }

    /// Allocate a `1..=512` x `1..=512` `DEPTH_COMPONENT24` texture for FBO depth attachment/sampling.
    pub fn tex_image_2d_depth24(&mut self, width: u32, height: u32) -> Result<u32, GlesError> {
        self.create_depth_texture(width, height, true)
    }

    fn create_depth_texture(
        &mut self,
        width: u32,
        height: u32,
        depth24: bool,
    ) -> Result<u32, GlesError> {
        if self.textures.len() >= MAX_TEXTURES {
            return Err(GlesError::ResourceLimit("texture limit exceeded"));
        }
        if width == 0 || height == 0 || width > MAX_SURFACE_DIM || height > MAX_SURFACE_DIM {
            return Err(GlesError::InvalidDimensions { width, height });
        }
        let id = self.alloc_id()?;
        let params = TextureParams {
            min_filter: TextureFilter::Nearest,
            mag_filter: TextureFilter::Nearest,
            wrap_s: TextureWrap::ClampToEdge,
            wrap_t: TextureWrap::ClampToEdge,
        };
        if let Some(angle) = self.angle.as_mut() {
            angle.upload_depth_texture_for_id(id, width, height, depth24, params)?;
        }
        let count = (width as usize) * (height as usize);
        self.textures.insert(
            id,
            Texture {
                width,
                height,
                rgba8: Vec::new(),
                depth_data: Some(vec![1.0f32; count]),
                mipmaps: Vec::new(),
                immutable_levels: 0,
                lod_bounds: DEFAULT_TEXTURE_LOD_BOUNDS,
                params,
            },
        );
        Ok(id)
    }

    /// Generate a 2x2 box-filter mipmap chain for `texture` (and call `glGenerateMipmap` on ANGLE).
    pub fn generate_mipmap(&mut self, texture: u32) -> Result<usize, GlesError> {
        let (base_w, base_h, base_rgba) = {
            let tex = self
                .textures
                .get(&texture)
                .ok_or(GlesError::InvalidTexture(texture))?;
            (tex.width, tex.height, tex.rgba8.clone())
        };
        if let Some(angle) = self.angle.as_mut() {
            angle.generate_mipmap_for_id(texture)?;
        }
        let mut mips = Vec::new();
        let (mut prev_w, mut prev_h) = (base_w, base_h);
        let mut prev = base_rgba;
        while prev_w > 1 || prev_h > 1 {
            let next_w = (prev_w / 2).max(1);
            let next_h = (prev_h / 2).max(1);
            let mut next = vec![0u8; (next_w as usize) * (next_h as usize) * 4];
            for y in 0..next_h {
                let sy0 = (y * 2).min(prev_h - 1);
                let sy1 = (sy0 + 1).min(prev_h - 1);
                for x in 0..next_w {
                    let sx0 = (x * 2).min(prev_w - 1);
                    let sx1 = (sx0 + 1).min(prev_w - 1);
                    let o00 = (sy0 as usize * prev_w as usize + sx0 as usize) * 4;
                    let o10 = (sy0 as usize * prev_w as usize + sx1 as usize) * 4;
                    let o01 = (sy1 as usize * prev_w as usize + sx0 as usize) * 4;
                    let o11 = (sy1 as usize * prev_w as usize + sx1 as usize) * 4;
                    let d = (y as usize * next_w as usize + x as usize) * 4;
                    for c in 0..4 {
                        let sum = u32::from(prev[o00 + c])
                            + u32::from(prev[o10 + c])
                            + u32::from(prev[o01 + c])
                            + u32::from(prev[o11 + c]);
                        next[d + c] = ((sum + 2) / 4) as u8;
                    }
                }
            }
            mips.push((next_w, next_h, next.clone()));
            prev_w = next_w;
            prev_h = next_h;
            prev = next;
        }
        let levels = 1 + mips.len();
        if let Some(tex) = self.textures.get_mut(&texture) {
            tex.mipmaps = mips;
        }
        Ok(levels)
    }

    pub fn mipmap_levels(&self, texture: u32) -> Result<usize, GlesError> {
        let tex = self
            .textures
            .get(&texture)
            .ok_or(GlesError::InvalidTexture(texture))?;
        Ok(1 + tex.mipmaps.len())
    }

    pub fn read_mipmap_level_rgba8(
        &self,
        texture: u32,
        level: usize,
    ) -> Result<(u32, u32, Vec<u8>), GlesError> {
        let tex = self
            .textures
            .get(&texture)
            .ok_or(GlesError::InvalidTexture(texture))?;
        if level == 0 {
            return Ok((tex.width, tex.height, tex.rgba8.clone()));
        }
        tex.mipmaps
            .get(level - 1)
            .cloned()
            .ok_or(GlesError::InvalidDimensions {
                width: level as u32,
                height: 0,
            })
    }

    /// Partially update the currently bound `ArrayBuffer` or `ElementArrayBuffer` from `GuestMemory`.
    pub fn buffer_sub_data(
        &mut self,
        mem: &GuestMemory,
        target: BufferTarget,
        offset: usize,
        addr: u64,
        byte_len: usize,
    ) -> Result<(), GlesError> {
        let buf_id = self.bound_id_for_target(target).ok_or(match target {
            BufferTarget::ElementArrayBuffer => GlesError::InvalidIndexBuffer,
            _ => GlesError::NoBufferBound,
        })?;
        let buf_len = self
            .buffers
            .get(&buf_id)
            .ok_or(GlesError::InvalidBuffer(buf_id))?
            .bytes
            .len();
        let end = offset
            .checked_add(byte_len)
            .ok_or(GlesError::InvalidIndexRange {
                offset,
                count: byte_len as u32,
                byte_len: buf_len,
            })?;
        if byte_len == 0 || end > buf_len {
            return Err(GlesError::InvalidIndexRange {
                offset,
                count: byte_len as u32,
                byte_len: buf_len,
            });
        }
        let mut patch = vec![0u8; byte_len];
        mem.read(addr, &mut patch)?;
        if let Some(angle) = self.angle.as_mut() {
            angle.buffer_sub_data_for_id(buf_id, target, offset, &patch)?;
        }
        let buf = self.buffers.get_mut(&buf_id).expect("checked");
        buf.bytes[offset..end].copy_from_slice(&patch);
        Ok(())
    }

    pub fn set_color_mask(&mut self, r: bool, g: bool, b: bool, a: bool) {
        self.color_mask = [r, g, b, a];
        if let Some(angle) = self.angle.as_mut() {
            angle.set_color_mask(r, g, b, a);
        }
    }

    /// Read GLSL ES 3.00 shader source from `GuestMemory`, validate, and compile.
    pub fn compile_shader(
        &mut self,
        mem: &GuestMemory,
        kind: ShaderKind,
        source_addr: u64,
        source_len: usize,
    ) -> Result<u32, GlesError> {
        if self.shaders.len() >= MAX_SHADERS {
            return Err(GlesError::ShaderLimit);
        }
        if source_len == 0 || source_len > MAX_SHADER_SOURCE_BYTES {
            return Err(GlesError::InvalidShaderLength(source_len));
        }
        let mut raw = vec![0u8; source_len];
        mem.read(source_addr, &mut raw)?;
        let source = std::str::from_utf8(&raw)
            .map_err(|_| GlesError::InvalidShaderUtf8)?
            .to_owned();
        if !source.trim_start().starts_with("#version 300 es") {
            return Err(GlesError::InvalidShaderVersion);
        }
        if let Err(err) = validate_glsl_syntax(&source) {
            return Err(GlesError::ShaderCompileFailed(err));
        }
        let id = self.alloc_id()?;
        if let Some(angle) = self.angle.as_mut() {
            angle.compile_shader_for_id(id, kind, &source)?;
        }
        self.shaders.insert(
            id,
            Shader {
                kind,
                _source: source,
                compiled: true,
                info_log: String::new(),
            },
        );
        Ok(id)
    }

    pub fn shader_compile_status(&self, shader: u32) -> Result<bool, GlesError> {
        let s = self
            .shaders
            .get(&shader)
            .ok_or(GlesError::InvalidShader(shader))?;
        Ok(s.compiled)
    }

    pub fn shader_info_log(&self, shader: u32) -> Result<&str, GlesError> {
        let s = self
            .shaders
            .get(&shader)
            .ok_or(GlesError::InvalidShader(shader))?;
        Ok(&s.info_log)
    }

    pub fn delete_shader(&mut self, shader: u32) -> Result<(), GlesError> {
        if self.shaders.remove(&shader).is_none() {
            return Err(GlesError::InvalidShader(shader));
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.delete_shader_for_id(shader);
        }
        Ok(())
    }

    /// Link a vertex shader and fragment shader into a program object.
    pub fn create_program(&mut self, vs: u32, fs: u32) -> Result<u32, GlesError> {
        if self.programs.len() >= MAX_PROGRAMS {
            return Err(GlesError::ResourceLimit("program limit exceeded"));
        }
        let v = self.shaders.get(&vs).ok_or(GlesError::InvalidShader(vs))?;
        let f = self.shaders.get(&fs).ok_or(GlesError::InvalidShader(fs))?;
        if v.kind != ShaderKind::Vertex {
            return Err(GlesError::ProgramLinkFailed("first shader is not vertex"));
        }
        if f.kind != ShaderKind::Fragment {
            return Err(GlesError::ProgramLinkFailed(
                "second shader is not fragment",
            ));
        }
        if !v.compiled || !f.compiled {
            return Err(GlesError::ProgramLinkFailed("attached shader not compiled"));
        }
        let uniform_blocks = parse_std140_uniform_blocks(&v._source, &f._source);
        let active_uniforms = parse_active_uniforms(&v._source, &f._source);
        let id = self.alloc_id()?;
        if let Some(angle) = self.angle.as_mut() {
            angle.create_program_for_id(id, vs, fs)?;
        }
        self.programs.insert(
            id,
            Program {
                _vs: vs,
                _fs: fs,
                linked: true,
                info_log: String::new(),
                uniforms_1i: BTreeMap::new(),
                uniforms_1ui: BTreeMap::new(),
                uniforms_1f: BTreeMap::new(),
                uniforms_2f: BTreeMap::new(),
                uniforms_3f: BTreeMap::new(),
                uniforms_4f: BTreeMap::new(),
                uniforms_mat2: BTreeMap::new(),
                uniforms_mat3: BTreeMap::new(),
                uniforms_mat4: BTreeMap::new(),
                uniforms_1iv: BTreeMap::new(),
                uniforms_2fv: BTreeMap::new(),
                uniforms_4iv: BTreeMap::new(),
                uniform_blocks,
                active_uniforms,
                attrib_bindings: BTreeMap::new(),
            },
        );
        Ok(id)
    }

    pub fn program_link_status(&self, program: u32) -> Result<bool, GlesError> {
        let p = self
            .programs
            .get(&program)
            .ok_or(GlesError::InvalidProgram(program))?;
        Ok(p.linked)
    }

    pub fn program_info_log(&self, program: u32) -> Result<&str, GlesError> {
        let p = self
            .programs
            .get(&program)
            .ok_or(GlesError::InvalidProgram(program))?;
        Ok(&p.info_log)
    }

    pub fn bind_attrib_location(
        &mut self,
        program: u32,
        index: u32,
        name: &str,
    ) -> Result<(), GlesError> {
        if index as usize >= MAX_VERTEX_ATTRIBS {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidAttribLocation(index));
        }
        validate_uniform_name(name)?;
        if !self.programs.contains_key(&program) {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidProgram(program));
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.bind_attrib_location(program, index, name)?;
        }
        if let Some(prog) = self.programs.get_mut(&program) {
            prog.attrib_bindings.insert(name.to_owned(), index);
        }
        Ok(())
    }

    pub fn get_active_uniform(
        &mut self,
        program: u32,
        index: u32,
    ) -> Result<ActiveUniformInfo, GlesError> {
        if !self.programs.contains_key(&program) {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidProgram(program));
        }
        if let Some(angle) = self.angle.as_ref() {
            return angle.get_active_uniform(program, index);
        }
        let prog = self.programs.get(&program).expect("checked");
        match prog.active_uniforms.get(index as usize) {
            Some(info) => Ok(info.clone()),
            None => {
                self.record_error(GL_INVALID_VALUE);
                Err(GlesError::InvalidAttribSpec(
                    "active uniform index out of range",
                ))
            }
        }
    }

    pub fn get_uniform_location(&mut self, program: u32, name: &str) -> Result<i32, GlesError> {
        validate_uniform_name(name)?;
        if !self.programs.contains_key(&program) {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidProgram(program));
        }
        if let Some(angle) = self.angle.as_ref() {
            return angle.get_uniform_location(program, name);
        }
        let prog = self.programs.get(&program).expect("checked");
        Ok(prog
            .active_uniforms
            .iter()
            .position(|u| u.name == name || u.name.strip_suffix("[0]") == Some(name))
            .map_or(-1, |idx| idx as i32))
    }

    pub fn release_shader_compiler(&mut self) -> Result<(), GlesError> {
        if let Some(angle) = self.angle.as_mut() {
            angle.release_shader_compiler()?;
        }
        Ok(())
    }

    pub fn tex_parameter_fv(
        &mut self,
        texture: u32,
        pname: u32,
        values: &[f32],
    ) -> Result<(), GlesError> {
        if !self.textures.contains_key(&texture) {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidTexture(texture));
        }
        if values.is_empty() || values.iter().any(|v| !v.is_finite()) {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidAttribSpec(
                "tex_parameter_fv requires non-empty finite values",
            ));
        }
        if !matches!(pname, GL_TEXTURE_MIN_LOD | GL_TEXTURE_MAX_LOD) {
            self.record_error(GL_INVALID_ENUM);
            return Err(GlesError::InvalidAttribSpec(
                "unsupported tex_parameter_fv pname",
            ));
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.tex_parameter_fv_for_id(texture, pname, values)?;
        }
        let tex = self.textures.get_mut(&texture).expect("checked");
        tex.lod_bounds[usize::from(pname == GL_TEXTURE_MAX_LOD)] = values[0];
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn compressed_tex_image_2d(
        &mut self,
        mem: &GuestMemory,
        level: i32,
        internal_format: u32,
        width: u32,
        height: u32,
        data_addr: u64,
        byte_len: usize,
    ) -> Result<u32, GlesError> {
        if self.textures.len() >= MAX_TEXTURES {
            return Err(GlesError::ResourceLimit("texture limit exceeded"));
        }
        if level < 0
            || width == 0
            || height == 0
            || width > MAX_SURFACE_DIM
            || height > MAX_SURFACE_DIM
        {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidDimensions { width, height });
        }
        if byte_len == 0 || byte_len > MAX_BUFFER_BYTES {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::ResourceLimit("invalid compressed texture size"));
        }
        let mut raw = vec![0u8; byte_len];
        mem.read(data_addr, &mut raw)?;
        if self.angle.is_none() {
            self.record_error(GL_INVALID_ENUM);
            return Err(GlesError::UnsupportedHost(
                "compressed texture decoding unavailable on software backend",
            ));
        }
        let id = self.alloc_id()?;
        let angle = self.angle.as_mut().expect("checked");
        angle.compressed_tex_image_2d_for_id(id, level, internal_format, width, height, &raw)?;
        self.textures.insert(
            id,
            Texture {
                width,
                height,
                rgba8: Vec::new(),
                depth_data: None,
                mipmaps: Vec::new(),
                immutable_levels: 0,
                lod_bounds: DEFAULT_TEXTURE_LOD_BOUNDS,
                params: TextureParams::default(),
            },
        );
        Ok(id)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn compressed_tex_sub_image_2d(
        &mut self,
        mem: &GuestMemory,
        texture: u32,
        level: i32,
        xoffset: u32,
        yoffset: u32,
        width: u32,
        height: u32,
        format: u32,
        data_addr: u64,
        byte_len: usize,
    ) -> Result<(), GlesError> {
        let Some((tw, th)) = self.textures.get(&texture).map(|t| (t.width, t.height)) else {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidTexture(texture));
        };
        if level < 0
            || width == 0
            || height == 0
            || xoffset.checked_add(width).is_none_or(|e| e > tw)
            || yoffset.checked_add(height).is_none_or(|e| e > th)
        {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidDimensions { width, height });
        }
        if byte_len == 0 || byte_len > MAX_BUFFER_BYTES {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::ResourceLimit("invalid compressed texture size"));
        }
        let mut raw = vec![0u8; byte_len];
        mem.read(data_addr, &mut raw)?;
        let Some(angle) = self.angle.as_mut() else {
            self.record_error(GL_INVALID_ENUM);
            return Err(GlesError::UnsupportedHost(
                "compressed texture decoding unavailable on software backend",
            ));
        };
        angle.compressed_tex_sub_image_2d_for_id(
            texture, level, xoffset, yoffset, width, height, format, &raw,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn copy_tex_sub_image_2d(
        &mut self,
        texture: u32,
        level: i32,
        xoffset: u32,
        yoffset: u32,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
    ) -> Result<(), GlesError> {
        let Some((tw, th, is_depth)) = self
            .textures
            .get(&texture)
            .map(|t| (t.width, t.height, t.depth_data.is_some()))
        else {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidTexture(texture));
        };
        if is_depth {
            self.record_error(GL_INVALID_OPERATION);
            return Err(GlesError::InvalidAttribSpec(
                "copy_tex_sub_image_2d does not support depth destination textures",
            ));
        }
        let (src_w, src_h) = self.framebuffer_dims(self.bound_read_framebuffer)?;
        if level != 0
            || width == 0
            || height == 0
            || x.checked_add(width).is_none_or(|e| e > src_w)
            || y.checked_add(height).is_none_or(|e| e > src_h)
            || xoffset.checked_add(width).is_none_or(|e| e > tw)
            || yoffset.checked_add(height).is_none_or(|e| e > th)
        {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidDimensions { width, height });
        }
        if let Some(fbo_id) = self.bound_read_framebuffer
            && let Some(fbo) = self.framebuffers.get(&fbo_id)
            && fbo.color_attachment == Some(texture)
        {
            self.record_error(GL_INVALID_OPERATION);
            return Err(GlesError::FramebufferIncomplete(
                FramebufferStatus::IncompleteAttachment,
            ));
        }
        let (_, _, src_px) = self.snapshot_framebuffer_rgba8(self.bound_read_framebuffer)?;
        if let Some(angle) = self.angle.as_mut() {
            angle.copy_tex_sub_image_2d_for_id(
                texture, level, xoffset, yoffset, x, y, width, height,
            )?;
        }
        let tex = self.textures.get_mut(&texture).expect("checked");
        for row in 0..height as usize {
            let src_off = (((y as usize + row) * src_w as usize) + x as usize) * 4;
            let dst_off = (((yoffset as usize + row) * tw as usize) + xoffset as usize) * 4;
            let len = width as usize * 4;
            tex.rgba8[dst_off..dst_off + len].copy_from_slice(&src_px[src_off..src_off + len]);
        }
        Ok(())
    }

    pub fn delete_program(&mut self, program: u32) -> Result<(), GlesError> {
        if self.programs.remove(&program).is_none() {
            return Err(GlesError::InvalidProgram(program));
        }
        if self.bound_program == Some(program) {
            self.bound_program = None;
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.delete_program_for_id(program);
        }
        Ok(())
    }

    pub fn use_program(&mut self, program: u32) -> Result<(), GlesError> {
        if !self.programs.contains_key(&program) {
            return Err(GlesError::InvalidProgram(program));
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.use_program_for_id(program)?;
        }
        self.bound_program = Some(program);
        Ok(())
    }

    /// Upload vertex buffer bytes from `GuestMemory` with explicit vertex stride.
    pub fn upload_buffer(
        &mut self,
        mem: &GuestMemory,
        addr: u64,
        byte_len: usize,
        stride_bytes: usize,
    ) -> Result<u32, GlesError> {
        self.upload_buffer_target(mem, BufferTarget::ArrayBuffer, addr, byte_len, stride_bytes)
    }

    pub fn upload_buffer_target(
        &mut self,
        mem: &GuestMemory,
        target: BufferTarget,
        addr: u64,
        byte_len: usize,
        stride_bytes: usize,
    ) -> Result<u32, GlesError> {
        if self.buffers.len() >= MAX_BUFFERS {
            return Err(GlesError::ResourceLimit("buffer limit exceeded"));
        }
        if byte_len == 0 || byte_len > MAX_BUFFER_BYTES {
            return Err(GlesError::ResourceLimit("invalid vertex buffer length"));
        }
        if stride_bytes == 0 || !byte_len.is_multiple_of(stride_bytes) {
            return Err(GlesError::ResourceLimit(
                "vertex buffer length not divisible by stride",
            ));
        }
        let mut bytes = vec![0u8; byte_len];
        mem.read(addr, &mut bytes)?;
        let id = self.alloc_id()?;
        if let Some(angle) = self.angle.as_mut() {
            angle.upload_buffer_for_id(id, target, &bytes)?;
        }
        self.buffers.insert(
            id,
            Buffer {
                target,
                vertex_count: byte_len / stride_bytes,
                _stride_bytes: stride_bytes,
                bytes,
                _index_type: None,
            },
        );
        Ok(id)
    }

    pub fn upload_index_buffer(
        &mut self,
        mem: &GuestMemory,
        addr: u64,
        byte_len: usize,
        index_type: IndexType,
    ) -> Result<u32, GlesError> {
        if self.buffers.len() >= MAX_BUFFERS {
            return Err(GlesError::ResourceLimit("buffer limit exceeded"));
        }
        let elem_size = index_type.byte_size();
        if byte_len == 0 || byte_len > MAX_BUFFER_BYTES || !byte_len.is_multiple_of(elem_size) {
            return Err(GlesError::ResourceLimit("invalid index buffer length"));
        }
        let mut bytes = vec![0u8; byte_len];
        mem.read(addr, &mut bytes)?;
        let id = self.alloc_id()?;
        if let Some(angle) = self.angle.as_mut() {
            angle.upload_buffer_for_id(id, BufferTarget::ElementArrayBuffer, &bytes)?;
        }
        self.buffers.insert(
            id,
            Buffer {
                target: BufferTarget::ElementArrayBuffer,
                vertex_count: byte_len / elem_size,
                _stride_bytes: elem_size,
                bytes,
                _index_type: Some(index_type),
            },
        );
        Ok(id)
    }

    pub fn delete_buffer(&mut self, buffer: u32) -> Result<(), GlesError> {
        if self.buffers.remove(&buffer).is_none() {
            return Err(GlesError::InvalidBuffer(buffer));
        }
        if self.bound_buffer == Some(buffer) {
            self.bound_buffer = None;
        }
        if self.bound_element_buffer == Some(buffer) {
            self.bound_element_buffer = None;
        }
        if self.bound_uniform_buffer == Some(buffer) {
            self.bound_uniform_buffer = None;
        }
        if self.bound_pixel_pack_buffer == Some(buffer) {
            self.bound_pixel_pack_buffer = None;
        }
        if self.bound_pixel_unpack_buffer == Some(buffer) {
            self.bound_pixel_unpack_buffer = None;
        }
        if self.bound_copy_read_buffer == Some(buffer) {
            self.bound_copy_read_buffer = None;
        }
        if self.bound_copy_write_buffer == Some(buffer) {
            self.bound_copy_write_buffer = None;
        }
        for slot in &mut self.uniform_buffer_bindings {
            if let Some(b) = slot
                && b.buffer == buffer
            {
                *slot = None;
            }
        }
        for slot in &mut self.attribs {
            if let Some(attr) = slot
                && attr.buffer == buffer
            {
                *slot = None;
            }
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.delete_buffer_for_id(buffer);
        }
        Ok(())
    }

    pub fn bind_buffer(&mut self, buffer: u32) -> Result<(), GlesError> {
        self.bind_buffer_target(BufferTarget::ArrayBuffer, Some(buffer))
    }

    fn bound_id_for_target(&self, target: BufferTarget) -> Option<u32> {
        match target {
            BufferTarget::ArrayBuffer => self.bound_buffer,
            BufferTarget::ElementArrayBuffer => self.bound_element_buffer,
            BufferTarget::PixelPackBuffer => self.bound_pixel_pack_buffer,
            BufferTarget::PixelUnpackBuffer => self.bound_pixel_unpack_buffer,
            BufferTarget::UniformBuffer => self.bound_uniform_buffer,
            BufferTarget::CopyReadBuffer => self.bound_copy_read_buffer,
            BufferTarget::CopyWriteBuffer => self.bound_copy_write_buffer,
        }
    }

    pub fn bind_buffer_target(
        &mut self,
        target: BufferTarget,
        buffer: Option<u32>,
    ) -> Result<(), GlesError> {
        if let Some(id) = buffer {
            let b = self.buffers.get(&id).ok_or(GlesError::InvalidBuffer(id))?;
            let generic_copy = matches!(
                target,
                BufferTarget::CopyReadBuffer | BufferTarget::CopyWriteBuffer
            );
            if !generic_copy && b.target != target {
                self.record_error(GL_INVALID_OPERATION);
                return Err(GlesError::InvalidAttribSpec("buffer target mismatch"));
            }
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.bind_buffer_for_id(target, buffer)?;
        }
        match target {
            BufferTarget::ArrayBuffer => self.bound_buffer = buffer,
            BufferTarget::ElementArrayBuffer => self.bound_element_buffer = buffer,
            BufferTarget::PixelPackBuffer => self.bound_pixel_pack_buffer = buffer,
            BufferTarget::PixelUnpackBuffer => self.bound_pixel_unpack_buffer = buffer,
            BufferTarget::UniformBuffer => self.bound_uniform_buffer = buffer,
            BufferTarget::CopyReadBuffer => self.bound_copy_read_buffer = buffer,
            BufferTarget::CopyWriteBuffer => self.bound_copy_write_buffer = buffer,
        }
        Ok(())
    }

    /// Copy `size` bytes from `read_target[read_offset..]` to `write_target[write_offset..]`.
    /// Rejects out-of-bounds ranges and overlapping intra-buffer copies (`GL_INVALID_VALUE`).
    pub fn copy_buffer_sub_data(
        &mut self,
        read_target: BufferTarget,
        write_target: BufferTarget,
        read_offset: usize,
        write_offset: usize,
        size: usize,
    ) -> Result<(), GlesError> {
        let Some(src_id) = self.bound_id_for_target(read_target) else {
            self.record_error(GL_INVALID_OPERATION);
            return Err(GlesError::NoBufferBound);
        };
        let Some(dst_id) = self.bound_id_for_target(write_target) else {
            self.record_error(GL_INVALID_OPERATION);
            return Err(GlesError::NoBufferBound);
        };
        let src_len = self
            .buffers
            .get(&src_id)
            .ok_or(GlesError::InvalidBuffer(src_id))?
            .bytes
            .len();
        let dst_len = self
            .buffers
            .get(&dst_id)
            .ok_or(GlesError::InvalidBuffer(dst_id))?
            .bytes
            .len();
        let Some(src_end) = read_offset.checked_add(size) else {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidIndexRange {
                offset: read_offset,
                count: size as u32,
                byte_len: src_len,
            });
        };
        let Some(dst_end) = write_offset.checked_add(size) else {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidIndexRange {
                offset: write_offset,
                count: size as u32,
                byte_len: dst_len,
            });
        };
        if size == 0 || src_end > src_len || dst_end > dst_len {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidIndexRange {
                offset: if src_end > src_len {
                    read_offset
                } else {
                    write_offset
                },
                count: size as u32,
                byte_len: if src_end > src_len { src_len } else { dst_len },
            });
        }
        if src_id == dst_id && read_offset < dst_end && write_offset < src_end {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidAttribSpec(
                "overlapping copy_buffer_sub_data range",
            ));
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.copy_buffer_sub_data(
                read_target,
                write_target,
                read_offset,
                write_offset,
                size,
            )?;
        }
        let chunk =
            self.buffers.get(&src_id).expect("checked").bytes[read_offset..src_end].to_vec();
        self.buffers.get_mut(&dst_id).expect("checked").bytes[write_offset..dst_end]
            .copy_from_slice(&chunk);
        Ok(())
    }

    /// Read `byte_len` bytes from `buffer[offset..]` into `GuestMemory` at `dst_addr`.
    /// When ANGLE is attached, maps directly from GPU buffer memory via `glMapBufferRange`.
    pub fn read_buffer_bytes(
        &self,
        mem: &mut GuestMemory,
        buffer: u32,
        offset: usize,
        dst_addr: u64,
        byte_len: usize,
    ) -> Result<(), GlesError> {
        let buf = self
            .buffers
            .get(&buffer)
            .ok_or(GlesError::InvalidBuffer(buffer))?;
        let end = offset
            .checked_add(byte_len)
            .ok_or(GlesError::InvalidIndexRange {
                offset,
                count: byte_len as u32,
                byte_len: buf.bytes.len(),
            })?;
        if byte_len == 0 || end > buf.bytes.len() {
            return Err(GlesError::InvalidIndexRange {
                offset,
                count: byte_len as u32,
                byte_len: buf.bytes.len(),
            });
        }
        if let Some(angle) = self.angle.as_ref() {
            let gpu_bytes = angle.read_buffer_bytes(buffer, buf.target, offset, byte_len)?;
            mem.write(dst_addr, &gpu_bytes)?;
            return Ok(());
        }
        mem.write(dst_addr, &buf.bytes[offset..end])?;
        Ok(())
    }

    /// Read the active RGBA8 framebuffer target into the bound `PixelPackBuffer` at `offset`.
    pub fn read_pixels_to_pbo(
        &mut self,
        width: u32,
        height: u32,
        offset: usize,
    ) -> Result<(), GlesError> {
        let (target_w, target_h) = self.active_target_dimensions()?;
        if width != target_w || height != target_h {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidDimensions { width, height });
        }
        if let Some(fbo_id) = self.bound_framebuffer {
            let fbo = self
                .framebuffers
                .get(&fbo_id)
                .ok_or(GlesError::InvalidFramebuffer(fbo_id))?;
            if fbo.color_attachment.is_none() && fbo.color_rbo.is_none() {
                self.record_error(GL_INVALID_FRAMEBUFFER_OPERATION);
                return Err(GlesError::FramebufferIncomplete(
                    FramebufferStatus::IncompleteMissingAttachment,
                ));
            }
        }
        let Some(pbo_id) = self.bound_pixel_pack_buffer else {
            self.record_error(GL_INVALID_OPERATION);
            return Err(GlesError::NoBufferBound);
        };
        let byte_len = (width as usize) * (height as usize) * 4;
        let pbo_len = self
            .buffers
            .get(&pbo_id)
            .ok_or(GlesError::InvalidBuffer(pbo_id))?
            .bytes
            .len();
        let Some(end) = offset.checked_add(byte_len) else {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidIndexRange {
                offset,
                count: byte_len as u32,
                byte_len: pbo_len,
            });
        };
        if end > pbo_len {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidIndexRange {
                offset,
                count: byte_len as u32,
                byte_len: pbo_len,
            });
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.read_pixels_to_pbo(pbo_id, width, height, offset)?;
            return Ok(());
        }
        let pixels = if let Some(fbo_id) = self.bound_framebuffer {
            let fbo = self.framebuffers.get(&fbo_id).expect("checked");
            if let Some(tex_id) = fbo.color_attachment {
                self.textures
                    .get(&tex_id)
                    .ok_or(GlesError::FramebufferIncomplete(
                        FramebufferStatus::IncompleteAttachment,
                    ))?
                    .rgba8
                    .clone()
            } else if let Some(rbo_id) = fbo.color_rbo {
                self.renderbuffers
                    .get(&rbo_id)
                    .ok_or(GlesError::FramebufferIncomplete(
                        FramebufferStatus::IncompleteAttachment,
                    ))?
                    .rgba8
                    .clone()
            } else {
                return Err(GlesError::FramebufferIncomplete(
                    FramebufferStatus::IncompleteMissingAttachment,
                ));
            }
        } else {
            self.surface
                .as_ref()
                .ok_or(GlesError::NoSurface)?
                .pixels
                .clone()
        };
        self.buffers.get_mut(&pbo_id).expect("checked").bytes[offset..end].copy_from_slice(&pixels);
        Ok(())
    }

    /// Upload a `1..=512` x `1..=512` RGBA8 texture from the bound `PixelUnpackBuffer` at `offset`.
    pub fn tex_image_2d_rgba8_from_pbo(
        &mut self,
        width: u32,
        height: u32,
        offset: usize,
    ) -> Result<u32, GlesError> {
        if self.textures.len() >= MAX_TEXTURES {
            return Err(GlesError::ResourceLimit("texture limit exceeded"));
        }
        if width == 0 || height == 0 || width > MAX_SURFACE_DIM || height > MAX_SURFACE_DIM {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidDimensions { width, height });
        }
        let Some(pbo_id) = self.bound_pixel_unpack_buffer else {
            self.record_error(GL_INVALID_OPERATION);
            return Err(GlesError::NoBufferBound);
        };
        let byte_len = (width as usize) * (height as usize) * 4;
        let Some(pbo_len) = self.buffers.get(&pbo_id).map(|b| b.bytes.len()) else {
            return Err(GlesError::InvalidBuffer(pbo_id));
        };
        let Some(end) = offset.checked_add(byte_len) else {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidIndexRange {
                offset,
                count: byte_len as u32,
                byte_len: pbo_len,
            });
        };
        if end > pbo_len {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidIndexRange {
                offset,
                count: byte_len as u32,
                byte_len: pbo_len,
            });
        }
        let rgba8 = self.buffers.get(&pbo_id).expect("checked").bytes[offset..end].to_vec();
        let id = self.alloc_id()?;
        let params = TextureParams::default();
        if let Some(angle) = self.angle.as_mut() {
            angle.upload_texture_from_pbo_for_id(id, pbo_id, width, height, offset, params)?;
        }
        self.textures.insert(
            id,
            Texture {
                width,
                height,
                rgba8,
                depth_data: None,
                mipmaps: Vec::new(),
                immutable_levels: 0,
                lod_bounds: DEFAULT_TEXTURE_LOD_BOUNDS,
                params,
            },
        );
        Ok(id)
    }

    pub fn upload_uniform_buffer(
        &mut self,
        mem: &GuestMemory,
        addr: u64,
        byte_len: usize,
    ) -> Result<u32, GlesError> {
        self.upload_buffer_target(mem, BufferTarget::UniformBuffer, addr, byte_len, 1)
    }

    fn record_error(&mut self, code: u32) {
        if self.last_error == GL_NO_ERROR {
            self.last_error = code;
        }
    }

    /// Return and clear the sticky GLES error code (also querying live ANGLE when clean).
    pub fn get_error(&mut self) -> u32 {
        if self.last_error != GL_NO_ERROR {
            let e = self.last_error;
            self.last_error = GL_NO_ERROR;
            return e;
        }
        if let Some(angle) = self.angle.as_ref() {
            return angle.get_error_code();
        }
        GL_NO_ERROR
    }

    pub fn get_integer_v(&self, pname: GlesCap) -> Result<i32, GlesError> {
        if let Some(angle) = self.angle.as_ref() {
            return angle.get_integer_v(pname);
        }
        Ok(match pname {
            GlesCap::MaxTextureSize => MAX_SURFACE_DIM as i32,
            GlesCap::NumExtensions => 0,
            GlesCap::MaxVertexAttribs => MAX_VERTEX_ATTRIBS as i32,
            GlesCap::MaxUniformBufferBindings => MAX_UNIFORM_BUFFER_BINDINGS as i32,
            GlesCap::UniformBufferOffsetAlignment => 256,
        })
    }

    pub fn get_string(&self, name: GlesStringName) -> Result<String, GlesError> {
        if let Some(angle) = self.angle.as_ref() {
            return angle.get_string(name);
        }
        Ok(match name {
            GlesStringName::Vendor => "a64_runtime".to_owned(),
            GlesStringName::Renderer => "a64_runtime software GLES 3.0".to_owned(),
            GlesStringName::Version => "OpenGL ES 3.0 a64_runtime".to_owned(),
            GlesStringName::ShadingLanguageVersion => "OpenGL ES GLSL ES 3.00".to_owned(),
        })
    }

    pub fn bind_buffer_base(
        &mut self,
        target: BufferTarget,
        index: u32,
        buffer: Option<u32>,
    ) -> Result<(), GlesError> {
        if target != BufferTarget::UniformBuffer {
            self.record_error(GL_INVALID_ENUM);
            return Err(GlesError::InvalidAttribSpec(
                "bind_buffer_base requires BufferTarget::UniformBuffer",
            ));
        }
        if index as usize >= MAX_UNIFORM_BUFFER_BINDINGS {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidAttribLocation(index));
        }
        let binding = if let Some(id) = buffer {
            let Some((buf_target, buf_len)) =
                self.buffers.get(&id).map(|b| (b.target, b.bytes.len()))
            else {
                self.record_error(GL_INVALID_VALUE);
                return Err(GlesError::InvalidBuffer(id));
            };
            if buf_target != BufferTarget::UniformBuffer {
                self.record_error(GL_INVALID_OPERATION);
                return Err(GlesError::InvalidAttribSpec("buffer target mismatch"));
            }
            Some(BufferBinding {
                buffer: id,
                offset: 0,
                size: buf_len,
            })
        } else {
            None
        };
        if let Some(angle) = self.angle.as_mut() {
            angle.bind_buffer_base(target, index, buffer)?;
        }
        self.uniform_buffer_bindings[index as usize] = binding;
        Ok(())
    }

    pub fn bind_buffer_range(
        &mut self,
        target: BufferTarget,
        index: u32,
        buffer: Option<u32>,
        offset: usize,
        size: usize,
    ) -> Result<(), GlesError> {
        if target != BufferTarget::UniformBuffer {
            self.record_error(GL_INVALID_ENUM);
            return Err(GlesError::InvalidAttribSpec(
                "bind_buffer_range requires BufferTarget::UniformBuffer",
            ));
        }
        if index as usize >= MAX_UNIFORM_BUFFER_BINDINGS {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidAttribLocation(index));
        }
        let binding = if let Some(id) = buffer {
            let Some((buf_target, buf_len)) =
                self.buffers.get(&id).map(|b| (b.target, b.bytes.len()))
            else {
                self.record_error(GL_INVALID_VALUE);
                return Err(GlesError::InvalidBuffer(id));
            };
            if buf_target != BufferTarget::UniformBuffer {
                self.record_error(GL_INVALID_OPERATION);
                return Err(GlesError::InvalidAttribSpec("buffer target mismatch"));
            }
            let Some(end) = offset.checked_add(size) else {
                self.record_error(GL_INVALID_VALUE);
                return Err(GlesError::InvalidIndexRange {
                    offset,
                    count: size as u32,
                    byte_len: buf_len,
                });
            };
            if size == 0 || end > buf_len {
                self.record_error(GL_INVALID_VALUE);
                return Err(GlesError::InvalidIndexRange {
                    offset,
                    count: size as u32,
                    byte_len: buf_len,
                });
            }
            Some(BufferBinding {
                buffer: id,
                offset,
                size,
            })
        } else {
            None
        };
        if let Some(angle) = self.angle.as_mut() {
            angle.bind_buffer_range(target, index, buffer, offset, size)?;
        }
        self.uniform_buffer_bindings[index as usize] = binding;
        Ok(())
    }

    pub fn get_uniform_block_index(&mut self, program: u32, name: &str) -> Result<u32, GlesError> {
        if !self.programs.contains_key(&program) {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidProgram(program));
        }
        if let Some(angle) = self.angle.as_ref() {
            return angle.get_uniform_block_index(program, name);
        }
        let prog = self.programs.get(&program).expect("checked");
        Ok(prog
            .uniform_blocks
            .iter()
            .position(|b| b.name == name)
            .map_or(GL_INVALID_INDEX, |idx| idx as u32))
    }

    pub fn uniform_block_binding(
        &mut self,
        program: u32,
        block_index: u32,
        binding: u32,
    ) -> Result<(), GlesError> {
        if binding as usize >= MAX_UNIFORM_BUFFER_BINDINGS {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidAttribLocation(binding));
        }
        let Some(block_count) = self.programs.get(&program).map(|p| p.uniform_blocks.len()) else {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidProgram(program));
        };
        if block_index as usize >= block_count {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidAttribSpec("invalid uniform block index"));
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.uniform_block_binding(program, block_index, binding)?;
        }
        if let Some(prog) = self.programs.get_mut(&program) {
            prog.uniform_blocks[block_index as usize].binding = Some(binding);
        }
        Ok(())
    }

    pub fn draw_buffers(&mut self, bufs: &[u32]) -> Result<(), GlesError> {
        if bufs.len() != 1 {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidAttribSpec(
                "draw_buffers supports exactly 1 buffer target",
            ));
        }
        let target = bufs[0];
        if !matches!(target, GL_NONE | GL_BACK | GL_COLOR_ATTACHMENT0) {
            self.record_error(GL_INVALID_ENUM);
            return Err(GlesError::InvalidAttribSpec("unsupported draw buffer enum"));
        }
        if (self.bound_framebuffer.is_none() && target == GL_COLOR_ATTACHMENT0)
            || (self.bound_framebuffer.is_some() && target == GL_BACK)
        {
            self.record_error(GL_INVALID_OPERATION);
            return Err(GlesError::InvalidAttribSpec(
                "draw buffer enum invalid for active framebuffer",
            ));
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.draw_buffers(bufs)?;
        }
        // In the one-color-buffer software subset, NONE disables the currently selected
        // DRAW target's output; BACK and COLOR_ATTACHMENT0 enable their respective targets.
        // Keep the same legacy vector for the native path.
        if let Some(id) = self.bound_framebuffer {
            if let Some(fbo) = self.framebuffers.get_mut(&id) {
                fbo.software_draw_color_enabled = target != GL_NONE;
            }
        } else {
            self.software_default_draw_color_enabled = target != GL_NONE;
        }
        self.draw_buffers = bufs.to_vec();
        Ok(())
    }

    fn draw_color_enabled(&self) -> bool {
        if self.angle.is_some() {
            self.draw_buffers.as_slice() != [GL_NONE]
        } else if let Some(id) = self.bound_framebuffer {
            self.framebuffers
                .get(&id)
                .is_some_and(|fbo| fbo.software_draw_color_enabled)
        } else {
            self.software_default_draw_color_enabled
        }
    }

    pub fn clear_buffer_fv(
        &mut self,
        buffer: u32,
        drawbuffer: i32,
        values: &[f32],
    ) -> Result<(), GlesError> {
        if drawbuffer != 0 {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidAttribSpec(
                "clear_buffer_fv drawbuffer must be 0",
            ));
        }
        match buffer {
            GL_COLOR => {
                if values.len() != 4 || values.iter().any(|v| !v.is_finite()) {
                    self.record_error(GL_INVALID_VALUE);
                    return Err(GlesError::InvalidAttribSpec(
                        "GL_COLOR clear_buffer_fv expects 4 finite floats",
                    ));
                }
            }
            GL_DEPTH => {
                if values.len() != 1 || !values[0].is_finite() {
                    self.record_error(GL_INVALID_VALUE);
                    return Err(GlesError::InvalidAttribSpec(
                        "GL_DEPTH clear_buffer_fv expects 1 finite float",
                    ));
                }
            }
            _ => {
                self.record_error(GL_INVALID_ENUM);
                return Err(GlesError::InvalidAttribSpec(
                    "unsupported clear_buffer_fv buffer enum",
                ));
            }
        }
        let (mut surf, fbo_pair) = self.take_active_target_surface()?;
        if let Some(angle) = self.angle.as_mut()
            && let Err(e) = angle.clear_buffer_fv(buffer, drawbuffer, values)
        {
            self.restore_active_target_surface(surf, fbo_pair);
            return Err(e);
        }
        let region = if self.scissor_enabled {
            self.scissor.unwrap_or(Viewport {
                x: 0,
                y: 0,
                width: surf.width,
                height: surf.height,
            })
        } else {
            Viewport {
                x: 0,
                y: 0,
                width: surf.width,
                height: surf.height,
            }
        };
        if buffer == GL_COLOR {
            if !surf.pixels.is_empty() && self.draw_color_enabled() {
                let pixel = [
                    quantize_unorm8(values[0]),
                    quantize_unorm8(values[1]),
                    quantize_unorm8(values[2]),
                    quantize_unorm8(values[3]),
                ];
                for py in region.y..region.y + region.height {
                    for px in region.x..region.x + region.width {
                        let s_off = ((py as usize) * (surf.width as usize) + (px as usize)) * 4;
                        for c in 0..4 {
                            if self.color_mask[c] {
                                surf.pixels[s_off + c] = pixel[c];
                            }
                        }
                    }
                }
            }
        } else if buffer == GL_DEPTH && self.depth_mask {
            let d = clamp01(values[0]);
            for py in region.y..region.y + region.height {
                for px in region.x..region.x + region.width {
                    let idx = (py as usize) * (surf.width as usize) + (px as usize);
                    surf.depth[idx] = d;
                }
            }
        }
        self.restore_active_target_surface(surf, fbo_pair);
        Ok(())
    }

    pub fn vertex_attrib_pointer(
        &mut self,
        location: u32,
        size: u8,
        stride: usize,
        offset: usize,
    ) -> Result<(), GlesError> {
        if location as usize >= MAX_VERTEX_ATTRIBS {
            return Err(GlesError::InvalidAttribLocation(location));
        }
        if !(1..=4).contains(&size) {
            return Err(GlesError::InvalidAttribSpec(
                "attribute component count must be 1..=4",
            ));
        }
        let buf_id = self.bound_buffer.ok_or(GlesError::NoBufferBound)?;
        let buf = self
            .buffers
            .get(&buf_id)
            .ok_or(GlesError::InvalidBuffer(buf_id))?;
        let elem_bytes = (size as usize) * 4;
        let effective_stride = if stride == 0 { elem_bytes } else { stride };
        let Some(end_in_vertex) = offset.checked_add(elem_bytes) else {
            return Err(GlesError::InvalidAttribSpec("attribute offset overflow"));
        };
        if end_in_vertex > effective_stride || offset >= buf.bytes.len() {
            return Err(GlesError::InvalidAttribSpec(
                "attribute offset/size exceeds stride or buffer length",
            ));
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.vertex_attrib_pointer(location, size, effective_stride, offset)?;
        }
        let prev = self.attribs[location as usize];
        let enabled = prev.is_some_and(|a| a.enabled);
        let divisor = prev.map_or(0, |a| a.divisor);
        self.attribs[location as usize] = Some(VertexAttrib {
            buffer: buf_id,
            size,
            stride: effective_stride,
            offset,
            enabled,
            divisor,
        });
        self.attrib_int_types[location as usize] = None;
        Ok(())
    }

    pub fn vertex_attrib_i_pointer(
        &mut self,
        location: u32,
        size: u8,
        data_type: IntAttribType,
        stride: usize,
        offset: usize,
    ) -> Result<(), GlesError> {
        if location as usize >= MAX_VERTEX_ATTRIBS {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidAttribLocation(location));
        }
        if !(1..=4).contains(&size) {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidAttribSpec(
                "integer attribute component count must be 1..=4",
            ));
        }
        let buf_id = self.bound_buffer.ok_or_else(|| {
            self.record_error(GL_INVALID_OPERATION);
            GlesError::NoBufferBound
        })?;
        let Some(buf_len) = self.buffers.get(&buf_id).map(|b| b.bytes.len()) else {
            return Err(GlesError::InvalidBuffer(buf_id));
        };
        let elem_bytes = (size as usize) * 4;
        let effective_stride = if stride == 0 { elem_bytes } else { stride };
        let Some(end_in_vertex) = offset.checked_add(elem_bytes) else {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidAttribSpec("attribute offset overflow"));
        };
        if end_in_vertex > effective_stride || offset >= buf_len {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidAttribSpec(
                "attribute offset/size exceeds stride or buffer length",
            ));
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.vertex_attrib_i_pointer(location, size, data_type, effective_stride, offset)?;
        }
        let prev = self.attribs[location as usize];
        let enabled = prev.is_some_and(|a| a.enabled);
        let divisor = prev.map_or(0, |a| a.divisor);
        self.attribs[location as usize] = Some(VertexAttrib {
            buffer: buf_id,
            size,
            stride: effective_stride,
            offset,
            enabled,
            divisor,
        });
        self.attrib_int_types[location as usize] = Some(data_type);
        Ok(())
    }

    pub fn vertex_attrib_int_type(
        &self,
        location: u32,
    ) -> Result<Option<IntAttribType>, GlesError> {
        if location as usize >= MAX_VERTEX_ATTRIBS {
            return Err(GlesError::InvalidAttribLocation(location));
        }
        Ok(self.attrib_int_types[location as usize])
    }

    /// Allocate an immutable 2D texture (`levels` within `1..=floor(log2(max(w, h))) + 1`).
    pub fn tex_storage_2d(
        &mut self,
        levels: u32,
        format: TextureStorageFormat,
        width: u32,
        height: u32,
    ) -> Result<u32, GlesError> {
        if self.textures.len() >= MAX_TEXTURES {
            return Err(GlesError::ResourceLimit("texture limit exceeded"));
        }
        if width == 0 || height == 0 || width > MAX_SURFACE_DIM || height > MAX_SURFACE_DIM {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidDimensions { width, height });
        }
        let max_levels = 32 - width.max(height).leading_zeros();
        if levels == 0 || levels > max_levels {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidDimensions {
                width: levels,
                height: max_levels,
            });
        }
        let id = self.alloc_id()?;
        let params = if format.is_depth() {
            TextureParams {
                min_filter: TextureFilter::Nearest,
                mag_filter: TextureFilter::Nearest,
                wrap_s: TextureWrap::ClampToEdge,
                wrap_t: TextureWrap::ClampToEdge,
            }
        } else {
            TextureParams::default()
        };
        if let Some(angle) = self.angle.as_mut() {
            angle.tex_storage_2d_for_id(id, levels, format, width, height, params)?;
        }
        let count = (width as usize) * (height as usize);
        let (rgba8, depth_data) = if format.is_depth() {
            (Vec::new(), Some(vec![1.0f32; count]))
        } else {
            (vec![0u8; count * 4], None)
        };
        let mut mipmaps = Vec::with_capacity(levels.saturating_sub(1) as usize);
        if !format.is_depth() {
            let (mut mw, mut mh) = (width, height);
            for _ in 1..levels {
                mw = (mw / 2).max(1);
                mh = (mh / 2).max(1);
                mipmaps.push((mw, mh, vec![0u8; (mw as usize) * (mh as usize) * 4]));
            }
        }
        self.textures.insert(
            id,
            Texture {
                width,
                height,
                rgba8,
                depth_data,
                mipmaps,
                immutable_levels: levels,
                lod_bounds: DEFAULT_TEXTURE_LOD_BOUNDS,
                params,
            },
        );
        Ok(id)
    }

    /// Retained `[min, max]` LOD state. The software sampler does not yet
    /// use these parameters for mip selection.
    pub fn texture_lod_bounds(&self, texture: u32) -> Result<[f32; 2], GlesError> {
        Ok(self
            .textures
            .get(&texture)
            .ok_or(GlesError::InvalidTexture(texture))?
            .lod_bounds)
    }

    pub fn texture_immutable_levels(&self, texture: u32) -> Result<u32, GlesError> {
        Ok(self
            .textures
            .get(&texture)
            .ok_or(GlesError::InvalidTexture(texture))?
            .immutable_levels)
    }

    pub fn fence_sync(&mut self) -> Result<u32, GlesError> {
        if self.syncs.len() >= MAX_SYNCS {
            return Err(GlesError::ResourceLimit("sync object limit exceeded"));
        }
        let id = self.alloc_id()?;
        if let Some(angle) = self.angle.as_mut() {
            angle.fence_sync_for_id(id)?;
        }
        self.syncs.insert(id, ());
        Ok(id)
    }

    pub fn client_wait_sync(
        &mut self,
        sync: u32,
        flags: u32,
        timeout_ns: u64,
    ) -> Result<SyncStatus, GlesError> {
        if !self.syncs.contains_key(&sync) {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidAttribSpec("unknown sync handle"));
        }
        if flags & !GL_SYNC_FLUSH_COMMANDS_BIT != 0 {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidAttribSpec("unsupported sync wait flags"));
        }
        if let Some(angle) = self.angle.as_mut() {
            return angle.client_wait_sync(sync, flags, timeout_ns);
        }
        Ok(SyncStatus::AlreadySignaled)
    }

    pub fn delete_sync(&mut self, sync: u32) -> Result<(), GlesError> {
        if self.syncs.remove(&sync).is_none() {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidAttribSpec("unknown sync handle"));
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.delete_sync_for_id(sync);
        }
        Ok(())
    }

    pub fn vertex_attrib_divisor(&mut self, location: u32, divisor: u32) -> Result<(), GlesError> {
        if location as usize >= MAX_VERTEX_ATTRIBS {
            return Err(GlesError::InvalidAttribLocation(location));
        }
        let attr = self.attribs[location as usize]
            .as_mut()
            .ok_or(GlesError::InvalidAttribSpec(
                "cannot set divisor on unconfigured vertex attribute",
            ))?;
        if let Some(angle) = self.angle.as_mut() {
            angle.vertex_attrib_divisor(location, divisor)?;
        }
        attr.divisor = divisor;
        Ok(())
    }

    pub fn enable_vertex_attrib_array(
        &mut self,
        location: u32,
        enabled: bool,
    ) -> Result<(), GlesError> {
        if location as usize >= MAX_VERTEX_ATTRIBS {
            return Err(GlesError::InvalidAttribLocation(location));
        }
        if let Some(attr) = &mut self.attribs[location as usize] {
            attr.enabled = enabled;
        } else if enabled {
            return Err(GlesError::InvalidAttribSpec(
                "cannot enable unconfigured vertex attribute",
            ));
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.enable_vertex_attrib_array(location, enabled)?;
        }
        Ok(())
    }

    /// Upload a `1..=512` x `1..=512` RGBA8 texture from `GuestMemory`.
    pub fn upload_texture_rgba8(
        &mut self,
        mem: &GuestMemory,
        addr: u64,
        width: u32,
        height: u32,
    ) -> Result<u32, GlesError> {
        self.upload_rgba8_with(width, height, |dst| mem.read(addr, dst))
    }

    fn upload_rgba8_with(
        &mut self,
        width: u32,
        height: u32,
        fill: impl FnOnce(&mut [u8]) -> Result<(), MemError>,
    ) -> Result<u32, GlesError> {
        if self.textures.len() >= MAX_TEXTURES {
            return Err(GlesError::ResourceLimit("texture limit exceeded"));
        }
        if width == 0 || height == 0 || width > MAX_SURFACE_DIM || height > MAX_SURFACE_DIM {
            return Err(GlesError::InvalidDimensions { width, height });
        }
        let byte_len = (width as usize) * (height as usize) * 4;
        let mut rgba8 = vec![0u8; byte_len];
        fill(&mut rgba8)?;
        let id = self.alloc_id()?;
        let params = TextureParams::default();
        if let Some(angle) = self.angle.as_mut() {
            angle.upload_texture_for_id(id, width, height, &rgba8, params)?;
        }
        self.textures.insert(
            id,
            Texture {
                width,
                height,
                rgba8,
                depth_data: None,
                mipmaps: Vec::new(),
                immutable_levels: 0,
                lod_bounds: DEFAULT_TEXTURE_LOD_BOUNDS,
                params,
            },
        );
        Ok(id)
    }

    /// Redefine level zero of an existing software color texture. Stage the full
    /// client image before committing; all other levels and object state stay put.
    fn replace_texture_base_rgba8(
        &mut self,
        mem: &GuestMemory,
        texture: u32,
        addr: u64,
        width: u32,
        height: u32,
    ) -> Result<(), GlesError> {
        if self.angle.is_some() {
            return Err(GlesError::UnsupportedHost(
                "software RGBA8 redefinition only",
            ));
        }
        let tex = self
            .textures
            .get(&texture)
            .ok_or(GlesError::InvalidTexture(texture))?;
        if tex.depth_data.is_some() || tex.immutable_levels != 0 {
            return Err(GlesError::InvalidAttribSpec(
                "expected a mutable color texture",
            ));
        }
        if addr == 0 || self.bound_pixel_unpack_buffer.is_some() {
            return Err(GlesError::InvalidAttribSpec(
                "RGBA8 redefinition requires client bytes",
            ));
        }
        if width == 0 || height == 0 || width > MAX_SURFACE_DIM || height > MAX_SURFACE_DIM {
            return Err(GlesError::InvalidDimensions { width, height });
        }
        let old_dims = (tex.width, tex.height);
        let row_bytes = (width as usize) * 4;
        let align = self.unpack_alignment as usize;
        let stride = row_bytes.div_ceil(align) * align;
        let mut source = vec![0; stride * (height as usize - 1) + row_bytes];
        mem.read(addr, &mut source)?;
        let rgba8 = if stride == row_bytes {
            source
        } else {
            let mut packed = Vec::with_capacity(row_bytes * height as usize);
            for row in source.chunks(stride) {
                packed.extend_from_slice(&row[..row_bytes]);
            }
            packed
        };
        let tex = self.textures.get_mut(&texture).expect("checked");
        tex.width = width;
        tex.height = height;
        tex.rgba8 = rgba8;
        if old_dims != (width, height) {
            for fbo in self.framebuffers.values_mut() {
                if fbo.color_attachment == Some(texture) {
                    // Drop only implicit side buffers for the old shape.
                    // Explicit texture/renderbuffer attachments keep their data and IDs.
                    fbo.depth.clear();
                    fbo.stencil.clear();
                    fbo.depth_dims = (0, 0);
                }
            }
        }
        Ok(())
    }

    pub fn tex_sub_image_2d_rgba8(
        &mut self,
        mem: &GuestMemory,
        texture: u32,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
        addr: u64,
    ) -> Result<(), GlesError> {
        let Some((tex_w, tex_h, is_depth)) = self
            .textures
            .get(&texture)
            .map(|t| (t.width, t.height, t.depth_data.is_some()))
        else {
            return Err(GlesError::InvalidTexture(texture));
        };
        let x_end = x
            .checked_add(width)
            .ok_or(GlesError::InvalidDimensions { width, height })?;
        let y_end = y
            .checked_add(height)
            .ok_or(GlesError::InvalidDimensions { width, height })?;
        if width == 0 || height == 0 || x_end > tex_w || y_end > tex_h {
            return Err(GlesError::InvalidDimensions { width, height });
        }
        if is_depth {
            self.record_error(GL_INVALID_OPERATION);
            return Err(GlesError::InvalidAttribSpec(
                "cannot upload RGBA8 into depth texture",
            ));
        }
        let byte_len = (width as usize) * (height as usize) * 4;
        let mut patch = vec![0u8; byte_len];
        mem.read(addr, &mut patch)?;
        if let Some(angle) = self.angle.as_mut() {
            angle.tex_sub_image_for_id(texture, x, y, width, height, &patch)?;
        }
        let tex = self.textures.get_mut(&texture).expect("checked");
        for row in 0..height as usize {
            let src_off = row * width as usize * 4;
            let dst_off = ((y as usize + row) * tex.width as usize + x as usize) * 4;
            tex.rgba8[dst_off..dst_off + width as usize * 4]
                .copy_from_slice(&patch[src_off..src_off + width as usize * 4]);
        }
        Ok(())
    }

    pub fn set_texture_params(
        &mut self,
        texture: u32,
        params: TextureParams,
    ) -> Result<(), GlesError> {
        let tex = self
            .textures
            .get_mut(&texture)
            .ok_or(GlesError::InvalidTexture(texture))?;
        tex.params = params;
        if let Some(angle) = self.angle.as_mut() {
            angle.set_texture_params_for_id(texture, params)?;
        }
        Ok(())
    }

    pub fn delete_texture(&mut self, texture: u32) -> Result<(), GlesError> {
        if self.textures.remove(&texture).is_none() {
            return Err(GlesError::InvalidTexture(texture));
        }
        for slot in &mut self.bound_textures {
            if *slot == Some(texture) {
                *slot = None;
            }
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.delete_texture_for_id(texture);
        }
        Ok(())
    }

    pub fn set_active_texture(&mut self, unit: u32) -> Result<(), GlesError> {
        if unit as usize >= MAX_TEXTURE_UNITS {
            return Err(GlesError::InvalidTextureUnit(unit));
        }
        self.active_texture_unit = unit;
        if let Some(angle) = self.angle.as_mut() {
            angle.active_texture(unit)?;
        }
        Ok(())
    }

    pub fn bind_texture(&mut self, texture: Option<u32>) -> Result<(), GlesError> {
        if let Some(id) = texture
            && !self.textures.contains_key(&id)
        {
            return Err(GlesError::InvalidTexture(id));
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.bind_texture_for_id(texture)?;
        }
        self.bound_textures[self.active_texture_unit as usize] = texture;
        Ok(())
    }

    pub fn set_uniform_1i(&mut self, name: &str, value: i32) -> Result<(), GlesError> {
        validate_uniform_name(name)?;
        let prog_id = self.bound_program.ok_or(GlesError::NoProgramBound)?;
        let prog = self
            .programs
            .get_mut(&prog_id)
            .ok_or(GlesError::InvalidProgram(prog_id))?;
        if let Some(angle) = self.angle.as_mut() {
            angle.set_uniform_1i(prog_id, name, value)?;
        }
        prog.uniforms_1i.insert(name.to_owned(), value);
        Ok(())
    }

    pub fn set_uniform_1f(&mut self, name: &str, value: f32) -> Result<(), GlesError> {
        validate_uniform_name(name)?;
        if !value.is_finite() {
            return Err(GlesError::InvalidUniform("non-finite uniform component"));
        }
        let prog_id = self.bound_program.ok_or(GlesError::NoProgramBound)?;
        let prog = self
            .programs
            .get_mut(&prog_id)
            .ok_or(GlesError::InvalidProgram(prog_id))?;
        if let Some(angle) = self.angle.as_mut() {
            angle.set_uniform_1f(prog_id, name, value)?;
        }
        prog.uniforms_1f.insert(name.to_owned(), value);
        Ok(())
    }

    /// Resolve a scalar float location using the same linked software
    /// metadata that produced it, not the bridge's earlier-name cache.
    pub(crate) fn set_owned_scalar_uniform_1f(
        &mut self,
        program: u32,
        location: i32,
        value: f32,
    ) -> Result<(), GlesError> {
        if self.backend_kind() != RenderBackendKind::Software {
            return Err(GlesError::InvalidUniform(
                "requires modeled software uniforms",
            ));
        }
        if self.bound_program != Some(program) {
            return Err(GlesError::NoProgramBound);
        }
        let current = self
            .programs
            .get(&program)
            .ok_or(GlesError::InvalidProgram(program))?;
        if !current.linked {
            return Err(GlesError::InvalidUniform("program is not linked"));
        }
        if location == -1 {
            return Ok(());
        }
        let uniform = usize::try_from(location)
            .ok()
            .and_then(|index| current.active_uniforms.get(index))
            .filter(|info| info.gl_type == 0x1406 && info.size == 1 && !info.name.ends_with("[0]"))
            .ok_or(GlesError::InvalidUniform(
                "expected a scalar GL_FLOAT location",
            ))?;
        let name = uniform.name.clone();
        self.set_uniform_1f(&name, value)
    }

    #[cfg(test)]
    pub(crate) fn uniform_1f_bits_for_test(&self, program: u32, name: &str) -> Option<u32> {
        self.programs
            .get(&program)?
            .uniforms_1f
            .get(name)
            .map(|value| value.to_bits())
    }

    pub fn set_uniform_2f(&mut self, name: &str, value: [f32; 2]) -> Result<(), GlesError> {
        validate_uniform_name(name)?;
        if value.iter().any(|c| !c.is_finite()) {
            return Err(GlesError::InvalidUniform("non-finite uniform component"));
        }
        let prog_id = self.bound_program.ok_or(GlesError::NoProgramBound)?;
        let prog = self
            .programs
            .get_mut(&prog_id)
            .ok_or(GlesError::InvalidProgram(prog_id))?;
        if let Some(angle) = self.angle.as_mut() {
            angle.set_uniform_2f(prog_id, name, value)?;
        }
        prog.uniforms_2f.insert(name.to_owned(), value);
        Ok(())
    }

    pub fn set_uniform_3f(&mut self, name: &str, value: [f32; 3]) -> Result<(), GlesError> {
        validate_uniform_name(name)?;
        if value.iter().any(|c| !c.is_finite()) {
            return Err(GlesError::InvalidUniform("non-finite uniform component"));
        }
        let prog_id = self.bound_program.ok_or(GlesError::NoProgramBound)?;
        let prog = self
            .programs
            .get_mut(&prog_id)
            .ok_or(GlesError::InvalidProgram(prog_id))?;
        if let Some(angle) = self.angle.as_mut() {
            angle.set_uniform_3f(prog_id, name, value)?;
        }
        prog.uniforms_3f.insert(name.to_owned(), value);
        Ok(())
    }

    pub fn set_uniform_matrix_3fv(&mut self, name: &str, value: [f32; 9]) -> Result<(), GlesError> {
        validate_uniform_name(name)?;
        if value.iter().any(|c| !c.is_finite()) {
            return Err(GlesError::InvalidUniform("non-finite uniform component"));
        }
        let prog_id = self.bound_program.ok_or(GlesError::NoProgramBound)?;
        let prog = self
            .programs
            .get_mut(&prog_id)
            .ok_or(GlesError::InvalidProgram(prog_id))?;
        if let Some(angle) = self.angle.as_mut() {
            angle.set_uniform_matrix_3fv(prog_id, name, &value)?;
        }
        prog.uniforms_mat3.insert(name.to_owned(), value);
        Ok(())
    }

    pub fn set_uniform_4f(&mut self, name: &str, value: [f32; 4]) -> Result<(), GlesError> {
        validate_uniform_name(name)?;
        if value.iter().any(|c| !c.is_finite()) {
            return Err(GlesError::InvalidUniform("non-finite uniform component"));
        }
        let prog_id = self.bound_program.ok_or(GlesError::NoProgramBound)?;
        let prog = self
            .programs
            .get_mut(&prog_id)
            .ok_or(GlesError::InvalidProgram(prog_id))?;
        if let Some(angle) = self.angle.as_mut() {
            angle.set_uniform_4f(prog_id, name, value)?;
        }
        prog.uniforms_4f.insert(name.to_owned(), value);
        Ok(())
    }

    pub fn set_uniform_1iv(&mut self, name: &str, values: &[i32]) -> Result<(), GlesError> {
        validate_uniform_name(name)?;
        if values.is_empty() {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidUniform("empty uniform array"));
        }
        let prog_id = self.bound_program.ok_or(GlesError::NoProgramBound)?;
        let prog = self
            .programs
            .get_mut(&prog_id)
            .ok_or(GlesError::InvalidProgram(prog_id))?;
        if let Some(angle) = self.angle.as_mut() {
            angle.set_uniform_1iv(prog_id, name, values)?;
        }
        prog.uniforms_1iv.insert(name.to_owned(), values.to_vec());
        Ok(())
    }

    pub fn set_uniform_2fv(&mut self, name: &str, values: &[f32]) -> Result<(), GlesError> {
        validate_uniform_name(name)?;
        if values.is_empty() || !values.len().is_multiple_of(2) {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidUniform(
                "uniform 2fv slice must be non-empty multiple of 2",
            ));
        }
        if values.iter().any(|v| !v.is_finite()) {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidUniform("non-finite uniform component"));
        }
        let prog_id = self.bound_program.ok_or(GlesError::NoProgramBound)?;
        let prog = self
            .programs
            .get_mut(&prog_id)
            .ok_or(GlesError::InvalidProgram(prog_id))?;
        if let Some(angle) = self.angle.as_mut() {
            angle.set_uniform_2fv(prog_id, name, values)?;
        }
        prog.uniforms_2fv.insert(name.to_owned(), values.to_vec());
        Ok(())
    }

    pub fn set_uniform_4iv(&mut self, name: &str, values: &[i32]) -> Result<(), GlesError> {
        validate_uniform_name(name)?;
        if values.is_empty() || !values.len().is_multiple_of(4) {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidUniform(
                "uniform 4iv slice must be non-empty multiple of 4",
            ));
        }
        let prog_id = self.bound_program.ok_or(GlesError::NoProgramBound)?;
        let prog = self
            .programs
            .get_mut(&prog_id)
            .ok_or(GlesError::InvalidProgram(prog_id))?;
        if let Some(angle) = self.angle.as_mut() {
            angle.set_uniform_4iv(prog_id, name, values)?;
        }
        prog.uniforms_4iv.insert(name.to_owned(), values.to_vec());
        Ok(())
    }

    pub fn set_uniform_mat4fv(&mut self, name: &str, value: [f32; 16]) -> Result<(), GlesError> {
        self.set_uniform_mat4fv_transpose(name, value, false)
    }

    pub fn set_uniform_1ui(&mut self, name: &str, value: u32) -> Result<(), GlesError> {
        validate_uniform_name(name)?;
        let prog_id = self.bound_program.ok_or(GlesError::NoProgramBound)?;
        let prog = self
            .programs
            .get_mut(&prog_id)
            .ok_or(GlesError::InvalidProgram(prog_id))?;
        if let Some(angle) = self.angle.as_mut() {
            angle.set_uniform_1ui(prog_id, name, value)?;
        }
        prog.uniforms_1ui.insert(name.to_owned(), value);
        Ok(())
    }

    pub fn set_uniform_mat2fv(
        &mut self,
        name: &str,
        value: [f32; 4],
        transpose: bool,
    ) -> Result<(), GlesError> {
        validate_uniform_name(name)?;
        if value.iter().any(|c| !c.is_finite()) {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidUniform("non-finite uniform component"));
        }
        let prog_id = self.bound_program.ok_or(GlesError::NoProgramBound)?;
        let prog = self
            .programs
            .get_mut(&prog_id)
            .ok_or(GlesError::InvalidProgram(prog_id))?;
        if let Some(angle) = self.angle.as_mut() {
            angle.set_uniform_mat2fv(prog_id, name, &value, transpose)?;
        }
        let stored = if transpose {
            [value[0], value[2], value[1], value[3]]
        } else {
            value
        };
        prog.uniforms_mat2.insert(name.to_owned(), stored);
        Ok(())
    }

    pub fn set_uniform_mat4fv_transpose(
        &mut self,
        name: &str,
        value: [f32; 16],
        transpose: bool,
    ) -> Result<(), GlesError> {
        validate_uniform_name(name)?;
        if value.iter().any(|c| !c.is_finite()) {
            self.record_error(GL_INVALID_VALUE);
            return Err(GlesError::InvalidUniform("non-finite uniform component"));
        }
        let prog_id = self.bound_program.ok_or(GlesError::NoProgramBound)?;
        let prog = self
            .programs
            .get_mut(&prog_id)
            .ok_or(GlesError::InvalidProgram(prog_id))?;
        if let Some(angle) = self.angle.as_mut() {
            angle.set_uniform_mat4fv_transpose(prog_id, name, &value, transpose)?;
        }
        let stored = if transpose {
            let mut t = [0.0f32; 16];
            for col in 0..4 {
                for row in 0..4 {
                    t[col * 4 + row] = value[row * 4 + col];
                }
            }
            t
        } else {
            value
        };
        prog.uniforms_mat4.insert(name.to_owned(), stored);
        Ok(())
    }

    pub fn uniform_4f(&self, name: &str) -> Result<Option<[f32; 4]>, GlesError> {
        let prog_id = self.bound_program.ok_or(GlesError::NoProgramBound)?;
        let prog = self
            .programs
            .get(&prog_id)
            .ok_or(GlesError::InvalidProgram(prog_id))?;
        Ok(prog.uniforms_4f.get(name).copied())
    }

    pub fn clear_color(&mut self, r: f32, g: f32, b: f32, a: f32) {
        self.clear_rgba = [r, g, b, a];
        if let Some(angle) = self.angle.as_mut() {
            angle.clear_color(r, g, b, a);
        }
    }

    pub fn clear_depth(&mut self, depth: f32) {
        self.clear_depth_val = clamp01(depth);
        if let Some(angle) = self.angle.as_mut() {
            angle.clear_depth(self.clear_depth_val);
        }
    }

    pub fn clear(&mut self) -> Result<(), GlesError> {
        self.clear_mask(true, false)
    }

    fn take_active_target_surface(&mut self) -> Result<(Surface, Option<FboTarget>), GlesError> {
        if let Some(fbo_id) = self.bound_framebuffer {
            let status = self.check_framebuffer_status()?;
            if status != FramebufferStatus::Complete {
                return Err(GlesError::FramebufferIncomplete(status));
            }
            let fbo = self
                .framebuffers
                .get_mut(&fbo_id)
                .ok_or(GlesError::InvalidFramebuffer(fbo_id))?;
            let color_tex_id = fbo.color_attachment;
            let color_rbo_id = fbo.color_rbo;
            let depth_tex_id = fbo.depth_tex;
            let depth_rbo_id = fbo.depth_rbo;
            let fallback_depth = if depth_tex_id.is_none() && depth_rbo_id.is_none() {
                std::mem::take(&mut fbo.depth)
            } else {
                Vec::new()
            };
            let fallback_stencil = if depth_rbo_id.is_none() {
                std::mem::take(&mut fbo.stencil)
            } else {
                Vec::new()
            };
            let (width, height, pixels) =
                if let Some(tid) = color_tex_id {
                    let tex =
                        self.textures
                            .get_mut(&tid)
                            .ok_or(GlesError::FramebufferIncomplete(
                                FramebufferStatus::IncompleteAttachment,
                            ))?;
                    (tex.width, tex.height, std::mem::take(&mut tex.rgba8))
                } else if let Some(rid) = color_rbo_id {
                    let rbo = self.renderbuffers.get_mut(&rid).ok_or(
                        GlesError::FramebufferIncomplete(FramebufferStatus::IncompleteAttachment),
                    )?;
                    (rbo.width, rbo.height, std::mem::take(&mut rbo.rgba8))
                } else if let Some(dtid) = depth_tex_id {
                    let dtex = self
                        .textures
                        .get(&dtid)
                        .ok_or(GlesError::FramebufferIncomplete(
                            FramebufferStatus::IncompleteAttachment,
                        ))?;
                    (dtex.width, dtex.height, Vec::new())
                } else if let Some(drid) = depth_rbo_id {
                    let drbo =
                        self.renderbuffers
                            .get(&drid)
                            .ok_or(GlesError::FramebufferIncomplete(
                                FramebufferStatus::IncompleteAttachment,
                            ))?;
                    (drbo.width, drbo.height, Vec::new())
                } else {
                    return Err(GlesError::FramebufferIncomplete(
                        FramebufferStatus::IncompleteMissingAttachment,
                    ));
                };
            let (mut depth, mut stencil) =
                if let Some(dtid) = depth_tex_id {
                    let dtex =
                        self.textures
                            .get_mut(&dtid)
                            .ok_or(GlesError::FramebufferIncomplete(
                                FramebufferStatus::IncompleteAttachment,
                            ))?;
                    let d = dtex
                        .depth_data
                        .as_mut()
                        .map(std::mem::take)
                        .unwrap_or_default();
                    (d, fallback_stencil)
                } else if let Some(did) = depth_rbo_id {
                    let drbo = self.renderbuffers.get_mut(&did).ok_or(
                        GlesError::FramebufferIncomplete(FramebufferStatus::IncompleteAttachment),
                    )?;
                    (
                        std::mem::take(&mut drbo.depth),
                        std::mem::take(&mut drbo.stencil),
                    )
                } else {
                    (fallback_depth, fallback_stencil)
                };
            let count = (width as usize) * (height as usize);
            if depth.len() != count {
                depth = vec![1.0f32; count];
            }
            if stencil.len() != count {
                stencil = vec![0u8; count];
            }
            Ok((
                Surface {
                    width,
                    height,
                    pixels,
                    depth,
                    stencil,
                },
                Some(FboTarget {
                    fbo_id,
                    color_tex_id,
                    color_rbo_id,
                    depth_tex_id,
                    depth_rbo_id,
                }),
            ))
        } else {
            let surf = self.surface.take().ok_or(GlesError::NoSurface)?;
            Ok((surf, None))
        }
    }

    fn restore_active_target_surface(&mut self, surf: Surface, target: Option<FboTarget>) {
        if let Some(t) = target {
            if let Some(tid) = t.color_tex_id
                && let Some(tex) = self.textures.get_mut(&tid)
            {
                tex.rgba8 = surf.pixels;
            } else if let Some(rid) = t.color_rbo_id
                && let Some(rbo) = self.renderbuffers.get_mut(&rid)
            {
                rbo.rgba8 = surf.pixels;
            }
            if let Some(dtid) = t.depth_tex_id
                && let Some(dtex) = self.textures.get_mut(&dtid)
            {
                dtex.depth_data = Some(surf.depth);
                if let Some(fbo) = self.framebuffers.get_mut(&t.fbo_id) {
                    fbo.stencil = surf.stencil;
                    fbo.depth_dims = (surf.width, surf.height);
                }
            } else if let Some(did) = t.depth_rbo_id
                && let Some(drbo) = self.renderbuffers.get_mut(&did)
            {
                drbo.depth = surf.depth;
                drbo.stencil = surf.stencil;
            } else if let Some(fbo) = self.framebuffers.get_mut(&t.fbo_id) {
                fbo.depth = surf.depth;
                fbo.stencil = surf.stencil;
                fbo.depth_dims = (surf.width, surf.height);
            }
        } else {
            self.surface = Some(surf);
        }
    }

    pub fn clear_mask(&mut self, color: bool, depth: bool) -> Result<(), GlesError> {
        self.clear_mask_all(color, depth, false)
    }

    pub fn clear_mask_all(
        &mut self,
        color: bool,
        depth: bool,
        stencil: bool,
    ) -> Result<(), GlesError> {
        let (mut surf, fbo_pair) = self.take_active_target_surface()?;
        if let Some(angle) = self.angle.as_mut()
            && let Err(e) = angle.clear(color, depth, stencil)
        {
            self.restore_active_target_surface(surf, fbo_pair);
            return Err(e);
        }
        let region = if self.scissor_enabled {
            self.scissor.unwrap_or(Viewport {
                x: 0,
                y: 0,
                width: surf.width,
                height: surf.height,
            })
        } else {
            Viewport {
                x: 0,
                y: 0,
                width: surf.width,
                height: surf.height,
            }
        };
        let pixel = [
            quantize_unorm8(self.clear_rgba[0]),
            quantize_unorm8(self.clear_rgba[1]),
            quantize_unorm8(self.clear_rgba[2]),
            quantize_unorm8(self.clear_rgba[3]),
        ];
        let draw_color = color && !surf.pixels.is_empty() && self.draw_color_enabled();
        for py in region.y..region.y + region.height {
            for px in region.x..region.x + region.width {
                let idx = (py as usize) * (surf.width as usize) + (px as usize);
                if draw_color {
                    let s_off = idx * 4;
                    for c in 0..4 {
                        if self.color_mask[c] {
                            surf.pixels[s_off + c] = pixel[c];
                        }
                    }
                }
                if depth && self.depth_mask {
                    surf.depth[idx] = self.clear_depth_val;
                }
                if stencil {
                    surf.stencil[idx] = (surf.stencil[idx] & !self.stencil_write_mask)
                        | (self.clear_stencil_val & self.stencil_write_mask);
                }
            }
        }
        self.restore_active_target_surface(surf, fbo_pair);
        Ok(())
    }

    pub fn read_stencil_u8(&self, width: u32, height: u32) -> Result<Vec<u8>, GlesError> {
        let surf = self.surface.as_ref().ok_or(GlesError::NoSurface)?;
        if width != surf.width || height != surf.height {
            return Err(GlesError::InvalidDimensions { width, height });
        }
        Ok(surf.stencil.clone())
    }

    /// Execute one typed `GlesCommand` packet against this context.
    pub fn dispatch_command(
        &mut self,
        mem: &mut GuestMemory,
        cmd: &GlesCommand,
    ) -> Result<GlesCommandResult, GlesError> {
        match cmd {
            GlesCommand::CreateSurface { width, height } => {
                self.create_surface(*width, *height)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::Viewport {
                x,
                y,
                width,
                height,
            } => {
                self.viewport(*x, *y, *width, *height)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::Scissor {
                x,
                y,
                width,
                height,
            } => {
                self.scissor(*x, *y, *width, *height)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetScissorTest(e) => {
                self.set_scissor_test(*e);
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetBlendEnabled(e) => {
                self.set_blend_enabled(*e);
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetBlendFunc { src, dst } => {
                self.set_blend_func(*src, *dst);
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetBlendFuncSeparate {
                src_rgb,
                dst_rgb,
                src_alpha,
                dst_alpha,
            } => {
                self.blend_func_separate(*src_rgb, *dst_rgb, *src_alpha, *dst_alpha);
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetCullFaceEnabled(e) => {
                self.set_cull_face_enabled(*e);
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::CullFace(m) => {
                self.cull_face(*m);
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::FrontFace(f) => {
                self.front_face(*f);
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::VertexAttribDivisor { location, divisor } => {
                self.vertex_attrib_divisor(*location, *divisor)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::DrawArraysInstanced {
                mode,
                first,
                count,
                instance_count,
            } => {
                self.draw_arrays_instanced(*mode, *first, *count, *instance_count)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::DrawElementsInstanced {
                mode,
                count,
                index_type,
                byte_offset,
                instance_count,
            } => {
                self.draw_elements_instanced(
                    *mode,
                    *count,
                    *index_type,
                    *byte_offset,
                    *instance_count,
                )?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::EglSwapInterval(interval) => {
                self.egl_swap_interval(*interval)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetDepthTest(e) => {
                self.set_depth_test(*e);
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetDepthMask(w) => {
                self.set_depth_mask(*w);
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetDepthFunc(f) => {
                self.set_depth_func(*f);
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetStencilTest(e) => {
                self.set_stencil_test(*e);
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::StencilFunc {
                func,
                reference,
                mask,
            } => {
                self.stencil_func(*func, *reference, *mask);
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::StencilOp {
                sfail,
                dpfail,
                dppass,
            } => {
                self.stencil_op(*sfail, *dpfail, *dppass);
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::StencilMask(m) => {
                self.stencil_mask(*m);
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetColorMask { r, g, b, a } => {
                self.set_color_mask(*r, *g, *b, *a);
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::ClearColor { r, g, b, a } => {
                self.clear_color(*r, *g, *b, *a);
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::ClearDepth(d) => {
                self.clear_depth(*d);
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::ClearStencil(s) => {
                self.clear_stencil(*s);
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::Clear {
                color,
                depth,
                stencil,
            } => {
                self.clear_mask_all(*color, *depth, *stencil)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::CompileShader {
                kind,
                source_addr,
                source_len,
            } => Ok(GlesCommandResult::Handle(self.compile_shader(
                mem,
                *kind,
                *source_addr,
                *source_len,
            )?)),
            GlesCommand::DeleteShader(id) => {
                self.delete_shader(*id)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::CreateProgram { vs, fs } => {
                Ok(GlesCommandResult::Handle(self.create_program(*vs, *fs)?))
            }
            GlesCommand::UseProgram(id) => {
                self.use_program(*id)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::DeleteProgram(id) => {
                self.delete_program(*id)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::UploadBuffer {
                target,
                addr,
                byte_len,
                stride_bytes,
            } => Ok(GlesCommandResult::Handle(self.upload_buffer_target(
                mem,
                *target,
                *addr,
                *byte_len,
                *stride_bytes,
            )?)),
            GlesCommand::UploadIndexBuffer {
                addr,
                byte_len,
                index_type,
            } => Ok(GlesCommandResult::Handle(self.upload_index_buffer(
                mem,
                *addr,
                *byte_len,
                *index_type,
            )?)),
            GlesCommand::BindBuffer { target, buffer } => {
                self.bind_buffer_target(*target, *buffer)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::DeleteBuffer(id) => {
                self.delete_buffer(*id)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::VertexAttribPointer {
                location,
                size,
                stride,
                offset,
            } => {
                self.vertex_attrib_pointer(*location, *size, *stride, *offset)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::EnableVertexAttribArray { location, enabled } => {
                self.enable_vertex_attrib_array(*location, *enabled)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::PixelStoreUnpackAlignment(a) => {
                self.pixel_store_unpack_alignment(*a)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::UploadTextureRgba8 {
                addr,
                width,
                height,
            } => Ok(GlesCommandResult::Handle(
                self.upload_texture_rgba8(mem, *addr, *width, *height)?,
            )),
            GlesCommand::ReplaceTextureBaseRgba8 {
                texture,
                addr,
                width,
                height,
            } => {
                self.replace_texture_base_rgba8(mem, *texture, *addr, *width, *height)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::UploadTextureRgb8 {
                addr,
                width,
                height,
            } => Ok(GlesCommandResult::Handle(
                self.tex_image_2d_rgb8(mem, *addr, *width, *height)?,
            )),
            GlesCommand::UploadTextureR8 {
                addr,
                width,
                height,
            } => Ok(GlesCommandResult::Handle(
                self.tex_image_2d_r8(mem, *addr, *width, *height)?,
            )),
            GlesCommand::UploadTextureRg8 {
                addr,
                width,
                height,
            } => Ok(GlesCommandResult::Handle(
                self.tex_image_2d_rg8(mem, *addr, *width, *height)?,
            )),
            GlesCommand::BufferSubData {
                target,
                offset,
                addr,
                byte_len,
            } => {
                self.buffer_sub_data(mem, *target, *offset, *addr, *byte_len)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::GenerateMipmap(tex) => {
                self.generate_mipmap(*tex)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::BindFramebufferTarget {
                target,
                framebuffer,
            } => {
                self.bind_framebuffer_target(*target, *framebuffer)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::BlitFramebuffer {
                src_x0,
                src_y0,
                src_x1,
                src_y1,
                dst_x0,
                dst_y0,
                dst_x1,
                dst_y1,
                filter,
            } => {
                self.blit_framebuffer(
                    *src_x0, *src_y0, *src_x1, *src_y1, *dst_x0, *dst_y0, *dst_x1, *dst_y1, *filter,
                )?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::TexSubImage2dRgba8 {
                texture,
                x,
                y,
                width,
                height,
                addr,
            } => {
                self.tex_sub_image_2d_rgba8(mem, *texture, *x, *y, *width, *height, *addr)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetTextureParams { texture, params } => {
                self.set_texture_params(*texture, *params)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetActiveTexture(u) => {
                self.set_active_texture(*u)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::BindTexture(t) => {
                self.bind_texture(*t)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::DeleteTexture(t) => {
                self.delete_texture(*t)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetUniform1i { name, value } => {
                self.set_uniform_1i(name, *value)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetUniform1f { name, value } => {
                self.set_uniform_1f(name, *value)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetUniform2f { name, value } => {
                self.set_uniform_2f(name, *value)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetUniform3f { name, value } => {
                self.set_uniform_3f(name, *value)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetUniform4f { name, value } => {
                self.set_uniform_4f(name, *value)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetUniformMat3fv { name, value } => {
                self.set_uniform_matrix_3fv(name, *value)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetUniformMat4fv { name, value } => {
                self.set_uniform_mat4fv(name, *value)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::CreateFramebuffer => {
                Ok(GlesCommandResult::Handle(self.create_framebuffer()?))
            }
            GlesCommand::BindFramebuffer(f) => {
                self.bind_framebuffer(*f)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::DeleteFramebuffer(f) => {
                self.delete_framebuffer(*f)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::FramebufferTexture2d(t) => {
                self.framebuffer_texture_2d(*t)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::FramebufferTexture2dAttachment {
                attachment,
                texture,
            } => {
                self.framebuffer_texture_2d_attachment(*attachment, *texture)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::DepthRangeF { near, far } => {
                self.depth_range_f(*near, *far)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::PolygonOffset { factor, units } => {
                self.polygon_offset(*factor, *units)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetPolygonOffsetFill(enabled) => {
                self.set_polygon_offset_fill(*enabled);
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::UploadDepthTexture {
                width,
                height,
                depth24,
            } => {
                let id = if *depth24 {
                    self.tex_image_2d_depth24(*width, *height)?
                } else {
                    self.tex_image_2d_depth16(*width, *height)?
                };
                Ok(GlesCommandResult::Handle(id))
            }
            GlesCommand::CreateRenderbuffer => {
                Ok(GlesCommandResult::Handle(self.create_renderbuffer()?))
            }
            GlesCommand::BindRenderbuffer(r) => {
                self.bind_renderbuffer(*r)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::DeleteRenderbuffer(r) => {
                self.delete_renderbuffer(*r)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::RenderbufferStorage {
                format,
                width,
                height,
            } => {
                self.renderbuffer_storage(*format, *width, *height)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::FramebufferRenderbuffer {
                attachment,
                renderbuffer,
            } => {
                self.framebuffer_renderbuffer(*attachment, *renderbuffer)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::CheckFramebufferStatus => Ok(GlesCommandResult::FramebufferStatus(
                self.check_framebuffer_status()?,
            )),
            GlesCommand::DrawArrays { mode, first, count } => {
                self.draw_arrays(*mode, *first, *count)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::DrawElements {
                mode,
                count,
                index_type,
                byte_offset,
            } => {
                self.draw_elements(*mode, *count, *index_type, *byte_offset)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::ReadPixelsRgba8 {
                dst_addr,
                width,
                height,
            } => {
                // Only the modeled software command selects the READ binding.
                // ANGLE retains the existing direct capture path and validation.
                if self.angle.is_some() {
                    self.read_pixels_rgba8(mem, *dst_addr, *width, *height)?;
                } else {
                    self.read_pixels_rgba8_from_binding(
                        self.bound_read_framebuffer,
                        mem,
                        *dst_addr,
                        *width,
                        *height,
                    )?;
                }
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::BindBufferBase {
                target,
                index,
                buffer,
            } => {
                self.bind_buffer_base(*target, *index, *buffer)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::BindBufferRange {
                target,
                index,
                buffer,
                offset,
                size,
            } => {
                self.bind_buffer_range(*target, *index, *buffer, *offset, *size)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::GetUniformBlockIndex { program, name } => Ok(GlesCommandResult::U32(
                self.get_uniform_block_index(*program, name)?,
            )),
            GlesCommand::UniformBlockBinding {
                program,
                block_index,
                binding,
            } => {
                self.uniform_block_binding(*program, *block_index, *binding)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::GetError => Ok(GlesCommandResult::U32(self.get_error())),
            GlesCommand::GetIntegerV(pname) => {
                Ok(GlesCommandResult::I32(self.get_integer_v(*pname)?))
            }
            GlesCommand::GetString(name) => Ok(GlesCommandResult::Text(self.get_string(*name)?)),
            GlesCommand::DrawBuffers(bufs) => {
                self.draw_buffers(bufs)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::ClearBufferFv {
                buffer,
                drawbuffer,
                values,
            } => {
                self.clear_buffer_fv(*buffer, *drawbuffer, values)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::ReadPixelsToPbo {
                width,
                height,
                offset,
            } => {
                self.read_pixels_to_pbo(*width, *height, *offset)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::TexImage2dRgba8FromPbo {
                width,
                height,
                offset,
            } => Ok(GlesCommandResult::Handle(
                self.tex_image_2d_rgba8_from_pbo(*width, *height, *offset)?,
            )),
            GlesCommand::CopyBufferSubData {
                read_target,
                write_target,
                read_offset,
                write_offset,
                size,
            } => {
                self.copy_buffer_sub_data(
                    *read_target,
                    *write_target,
                    *read_offset,
                    *write_offset,
                    *size,
                )?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::ReadBufferBytes {
                buffer,
                offset,
                dst_addr,
                byte_len,
            } => {
                self.read_buffer_bytes(mem, *buffer, *offset, *dst_addr, *byte_len)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetUniform1iv { name, values } => {
                self.set_uniform_1iv(name, values)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetUniform2fv { name, values } => {
                self.set_uniform_2fv(name, values)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetUniform4iv { name, values } => {
                self.set_uniform_4iv(name, values)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::VertexAttribIPointer {
                location,
                size,
                data_type,
                stride,
                offset,
            } => {
                self.vertex_attrib_i_pointer(*location, *size, *data_type, *stride, *offset)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetUniform1ui { name, value } => {
                self.set_uniform_1ui(name, *value)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetUniformMat2fv {
                name,
                value,
                transpose,
            } => {
                self.set_uniform_mat2fv(name, *value, *transpose)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SetUniformMat4fvTranspose {
                name,
                value,
                transpose,
            } => {
                self.set_uniform_mat4fv_transpose(name, *value, *transpose)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::FenceSync => Ok(GlesCommandResult::Handle(self.fence_sync()?)),
            GlesCommand::ClientWaitSync {
                sync,
                flags,
                timeout_ns,
            } => Ok(GlesCommandResult::SyncStatus(self.client_wait_sync(
                *sync,
                *flags,
                *timeout_ns,
            )?)),
            GlesCommand::DeleteSync(sync) => {
                self.delete_sync(*sync)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::TexStorage2d {
                levels,
                format,
                width,
                height,
            } => Ok(GlesCommandResult::Handle(
                self.tex_storage_2d(*levels, *format, *width, *height)?,
            )),
            GlesCommand::GenSampler => Ok(GlesCommandResult::Handle(self.gen_sampler()?)),
            GlesCommand::DeleteSampler(s) => {
                self.delete_sampler(*s)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::BindSampler { unit, sampler } => {
                self.bind_sampler(*unit, *sampler)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::SamplerParameterI {
                sampler,
                pname,
                value,
            } => {
                self.sampler_parameter_i(*sampler, *pname, *value)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::TexParameterF {
                texture,
                pname,
                value,
            } => {
                self.tex_parameter_f(*texture, *pname, *value)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::PixelStoreI { pname, param } => {
                self.pixel_store_i(*pname, *param)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::ActiveTexture(unit) => {
                self.active_texture(*unit)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::GetStringI { name, index } => {
                Ok(GlesCommandResult::Text(self.get_string_i(*name, *index)?))
            }
            GlesCommand::ReadBuffer(mode) => {
                self.read_buffer(*mode)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::BindAttribLocation {
                program,
                index,
                name,
            } => {
                self.bind_attrib_location(*program, *index, name)?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::CompressedTexImage2d {
                level,
                internal_format,
                width,
                height,
                data_addr,
                byte_len,
            } => Ok(GlesCommandResult::Handle(self.compressed_tex_image_2d(
                mem,
                *level,
                *internal_format,
                *width,
                *height,
                *data_addr,
                *byte_len,
            )?)),
            GlesCommand::CompressedTexSubImage2d {
                texture,
                level,
                xoffset,
                yoffset,
                width,
                height,
                format,
                data_addr,
                byte_len,
            } => {
                self.compressed_tex_sub_image_2d(
                    mem, *texture, *level, *xoffset, *yoffset, *width, *height, *format,
                    *data_addr, *byte_len,
                )?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::CopyTexSubImage2d {
                texture,
                level,
                xoffset,
                yoffset,
                x,
                y,
                width,
                height,
            } => {
                self.copy_tex_sub_image_2d(
                    *texture, *level, *xoffset, *yoffset, *x, *y, *width, *height,
                )?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::GetActiveUniform { program, index } => Ok(
                GlesCommandResult::ActiveUniform(self.get_active_uniform(*program, *index)?),
            ),
            GlesCommand::GetUniformLocation { program, name } => Ok(GlesCommandResult::I32(
                self.get_uniform_location(*program, name)?,
            )),
            GlesCommand::ReleaseShaderCompiler => {
                self.release_shader_compiler()?;
                Ok(GlesCommandResult::Unit)
            }
            GlesCommand::TexParameterFv {
                texture,
                pname,
                values,
            } => {
                self.tex_parameter_fv(*texture, *pname, values)?;
                Ok(GlesCommandResult::Unit)
            }
        }
    }

    fn raster_config(&self, vp: Viewport) -> RasterConfig {
        RasterConfig {
            vp,
            scissor: if self.scissor_enabled {
                self.scissor
            } else {
                None
            },
            blend_enabled: self.blend_enabled,
            blend_src_rgb: self.blend_src_rgb,
            blend_dst_rgb: self.blend_dst_rgb,
            blend_src_alpha: self.blend_src_alpha,
            blend_dst_alpha: self.blend_dst_alpha,
            cull_face_enabled: self.cull_face_enabled,
            cull_mode: self.cull_mode,
            front_face: self.front_face,
            depth_test: self.depth_test,
            depth_mask: self.depth_mask,
            depth_func: self.depth_func,
            polygon_offset_fill: self.polygon_offset_fill,
            polygon_offset_factor: self.polygon_offset_factor,
            polygon_offset_units: self.polygon_offset_units,
            stencil_test: self.stencil_test,
            stencil_func: self.stencil_func,
            stencil_ref: self.stencil_ref,
            stencil_func_mask: self.stencil_func_mask,
            stencil_write_mask: self.stencil_write_mask,
            stencil_sfail: self.stencil_sfail,
            stencil_dpfail: self.stencil_dpfail,
            stencil_dppass: self.stencil_dppass,
            color_mask: if !self.draw_color_enabled() {
                [false; 4]
            } else {
                self.color_mask
            },
        }
    }

    fn load_vertex(
        &self,
        vertex_index: usize,
        instance_index: u32,
        vp: Viewport,
        mvp: Option<&[f32; 16]>,
    ) -> Result<Option<RasterVertex>, GlesError> {
        let attr_idx = |a: &VertexAttrib| -> usize {
            if a.divisor == 0 {
                vertex_index
            } else {
                (instance_index / a.divisor) as usize
            }
        };
        let pos_attr = self.attribs[0].ok_or(GlesError::NoVertexAttribEnabled)?;
        let mut pos = read_vertex_vec4(&self.buffers, &pos_attr, attr_idx(&pos_attr))?;
        if let Some(off_attr) = self.attribs[3]
            && off_attr.enabled
        {
            let off = read_vertex_vec4(&self.buffers, &off_attr, attr_idx(&off_attr))?;
            pos[0] += off[0];
            pos[1] += off[1];
            pos[2] += off[2];
        }
        let clip = match mvp {
            Some(m) => mul_mat4_vec4(m, pos),
            None => pos,
        };
        if clip.iter().any(|v| !v.is_finite()) || clip[3].abs() < 1e-6 {
            return Ok(None);
        }
        let inv_w = 1.0 / clip[3];
        let ndc_x = clip[0] * inv_w;
        let ndc_y = clip[1] * inv_w;
        let ndc_z = clip[2] * inv_w;

        let uv = match self.attribs[1] {
            Some(a) if a.enabled => {
                let v = read_vertex_vec4(&self.buffers, &a, attr_idx(&a))?;
                [v[0], v[1]]
            }
            _ => [0.0, 0.0],
        };
        let color = match self.attribs[2] {
            Some(a) if a.enabled => read_vertex_vec4(&self.buffers, &a, attr_idx(&a))?,
            _ => [1.0, 1.0, 1.0, 1.0],
        };

        Ok(Some(RasterVertex {
            sx: vp.x as f32 + (ndc_x * 0.5 + 0.5) * vp.width as f32,
            sy: vp.y as f32 + (ndc_y * 0.5 + 0.5) * vp.height as f32,
            sz: self.depth_near + (ndc_z * 0.5 + 0.5) * (self.depth_far - self.depth_near),
            inv_w,
            uv,
            color,
        }))
    }

    fn resolve_draw_uniforms(&self, prog: &Program) -> ([f32; 4], Option<[f32; 16]>) {
        let mut u_color = prog
            .uniforms_4f
            .get("u_color")
            .copied()
            .unwrap_or([1.0, 1.0, 1.0, 1.0]);
        let mut mvp = prog.uniforms_mat4.get("u_mvp").copied();
        for block in &prog.uniform_blocks {
            let Some(binding_idx) = block.binding else {
                continue;
            };
            let Some(Some(b)) = self.uniform_buffer_bindings.get(binding_idx as usize) else {
                continue;
            };
            let Some(buf) = self.buffers.get(&b.buffer) else {
                continue;
            };
            let Some(end) = b.offset.checked_add(b.size) else {
                continue;
            };
            if end > buf.bytes.len() {
                continue;
            }
            let slice = &buf.bytes[b.offset..end];
            if let Some(off) = block.color_offset
                && off + 16 <= slice.len()
            {
                let mut c = [0.0f32; 4];
                for (i, item) in c.iter_mut().enumerate() {
                    let p = off + i * 4;
                    *item =
                        f32::from_le_bytes([slice[p], slice[p + 1], slice[p + 2], slice[p + 3]]);
                }
                u_color = c;
            }
            if let Some(off) = block.mvp_offset
                && off + 64 <= slice.len()
            {
                let mut m = [0.0f32; 16];
                for (i, item) in m.iter_mut().enumerate() {
                    let p = off + i * 4;
                    *item =
                        f32::from_le_bytes([slice[p], slice[p + 1], slice[p + 2], slice[p + 3]]);
                }
                mvp = Some(m);
            }
        }
        (u_color, mvp)
    }

    fn rasterize_primitive_list(
        &mut self,
        mode: DrawMode,
        indices: &[usize],
        instance_index: u32,
        vp: Viewport,
        u_color: [f32; 4],
        mvp: Option<[f32; 16]>,
        tex_id: Option<u32>,
    ) -> Result<(), GlesError> {
        let mut verts = Vec::with_capacity(indices.len());
        for &vi in indices {
            verts.push(self.load_vertex(vi, instance_index, vp, mvp.as_ref())?);
        }
        let cfg = self.raster_config(vp);
        let (mut surf, fbo_pair) = self.take_active_target_surface()?;
        if let Some(ref target) = fbo_pair
            && target.color_tex_id.is_some()
            && tex_id == target.color_tex_id
        {
            self.restore_active_target_surface(surf, fbo_pair);
            return Err(GlesError::FramebufferIncomplete(
                FramebufferStatus::IncompleteAttachment,
            ));
        }
        let tex_owned;
        let tex = if let Some(id) = tex_id {
            if let Some(base) = self.textures.get(&id) {
                if let Some(sid) = self.bound_samplers[self.active_texture_unit as usize]
                    && let Some(sparams) = self.samplers.get(&sid)
                {
                    let mut t = base.clone();
                    t.params = *sparams;
                    tex_owned = Some(t);
                    tex_owned.as_ref()
                } else {
                    Some(base)
                }
            } else {
                None
            }
        } else {
            None
        };
        let stats = &mut self.stats;

        match mode {
            DrawMode::Points => {
                for v in verts.into_iter().flatten() {
                    if v.sx < 0.0 || v.sy < 0.0 {
                        continue;
                    }
                    stats.primitives_rasterized = stats.primitives_rasterized.saturating_add(1);
                    let mut frag = [
                        v.color[0] * u_color[0],
                        v.color[1] * u_color[1],
                        v.color[2] * u_color[2],
                        v.color[3] * u_color[3],
                    ];
                    if let Some(t) = tex {
                        let texel = sample_texture_rgba(t, v.uv[0], v.uv[1]);
                        for c in 0..4 {
                            frag[c] *= texel[c];
                        }
                    }
                    write_fragment(
                        &mut surf,
                        &cfg,
                        stats,
                        v.sx.floor() as u32,
                        v.sy.floor() as u32,
                        v.sz,
                        frag,
                    );
                }
            }
            DrawMode::Lines => {
                for pair in verts.chunks_exact(2) {
                    if let (Some(a), Some(b)) = (pair[0], pair[1]) {
                        rasterize_line(&mut surf, &cfg, tex, u_color, stats, a, b);
                    }
                }
            }
            DrawMode::LineStrip => {
                for pair in verts.windows(2) {
                    if let (Some(a), Some(b)) = (pair[0], pair[1]) {
                        rasterize_line(&mut surf, &cfg, tex, u_color, stats, a, b);
                    }
                }
            }
            DrawMode::Triangles => {
                for tri in verts.chunks_exact(3) {
                    if let (Some(a), Some(b), Some(c)) = (tri[0], tri[1], tri[2]) {
                        rasterize_triangle(&mut surf, &cfg, tex, u_color, stats, a, b, c);
                    }
                }
            }
            DrawMode::TriangleStrip => {
                for i in 0..verts.len().saturating_sub(2) {
                    let (a, b, c) = if i % 2 == 0 {
                        (verts[i], verts[i + 1], verts[i + 2])
                    } else {
                        (verts[i + 1], verts[i], verts[i + 2])
                    };
                    if let (Some(a), Some(b), Some(c)) = (a, b, c) {
                        rasterize_triangle(&mut surf, &cfg, tex, u_color, stats, a, b, c);
                    }
                }
            }
            DrawMode::TriangleFan => {
                if let Some(Some(center)) = verts.first().copied() {
                    for i in 1..verts.len().saturating_sub(1) {
                        if let (Some(b), Some(c)) = (verts[i], verts[i + 1]) {
                            rasterize_triangle(&mut surf, &cfg, tex, u_color, stats, center, b, c);
                        }
                    }
                }
            }
        }
        self.restore_active_target_surface(surf, fbo_pair);
        Ok(())
    }

    /// Rasterize into the active viewport using the bound program, vertex buffer,
    /// `u_color` / `u_mvp` uniforms, and optional RGBA8 texture.
    ///
    /// When no vertex attribute array is enabled, preserves the legacy Stage 2A
    /// full-viewport fill / texture-modulation behavior. When attribute location 0
    /// is enabled, performs true geometric rasterization from guest vertex buffers.
    pub fn draw_arrays(&mut self, mode: DrawMode, first: u32, count: u32) -> Result<(), GlesError> {
        let vp = self.viewport.ok_or(GlesError::NoSurface)?;
        let _ = self.active_target_dimensions()?;
        let prog_id = self.bound_program.ok_or(GlesError::NoProgramBound)?;
        let prog = self
            .programs
            .get(&prog_id)
            .ok_or(GlesError::InvalidProgram(prog_id))?;
        let buf_id = self.bound_buffer.ok_or(GlesError::NoBufferBound)?;
        let buf = self
            .buffers
            .get(&buf_id)
            .ok_or(GlesError::InvalidBuffer(buf_id))?;

        let range_ok = count > 0
            && (first as usize)
                .checked_add(count as usize)
                .is_some_and(|end| end <= buf.vertex_count);
        if !range_ok {
            return Err(GlesError::InvalidDrawRange {
                first,
                count,
                vertex_count: buf.vertex_count,
            });
        }

        let (u_color, mvp) = self.resolve_draw_uniforms(prog);
        let tex_id = self.bound_textures[self.active_texture_unit as usize];

        let pos_enabled = self.attribs[0].is_some_and(|a| a.enabled);
        if pos_enabled {
            if let Some(fbo_id) = self.bound_framebuffer
                && let Some(fbo) = self.framebuffers.get(&fbo_id)
                && ((fbo.color_attachment.is_some() && fbo.color_attachment == tex_id)
                    || (fbo.depth_tex.is_some() && fbo.depth_tex == tex_id))
            {
                return Err(GlesError::FramebufferIncomplete(
                    FramebufferStatus::IncompleteAttachment,
                ));
            }
            if let Some(angle) = self.angle.as_mut() {
                angle.draw_arrays(mode, first, count)?;
            }
            let indices: Vec<usize> = (first as usize..first as usize + count as usize).collect();
            self.stats.draw_calls = self.stats.draw_calls.saturating_add(1);
            self.stats.vertices_submitted = self
                .stats
                .vertices_submitted
                .saturating_add(u64::from(count));
            return self.rasterize_primitive_list(mode, &indices, 0, vp, u_color, mvp, tex_id);
        }

        // Legacy Stage 2A full-viewport fill / texture-modulation path.
        let color_scale = [
            clamp01(u_color[0]),
            clamp01(u_color[1]),
            clamp01(u_color[2]),
            clamp01(u_color[3]),
        ];
        let cfg = self.raster_config(vp);
        let (mut surf, fbo_pair) = self.take_active_target_surface()?;
        if let Some(ref target) = fbo_pair
            && target.color_tex_id.is_some()
            && tex_id == target.color_tex_id
        {
            self.restore_active_target_surface(surf, fbo_pair);
            return Err(GlesError::FramebufferIncomplete(
                FramebufferStatus::IncompleteAttachment,
            ));
        }
        let tex = if let Some(tid) = tex_id {
            match self.textures.get(&tid) {
                Some(t) => Some(t),
                None => {
                    self.restore_active_target_surface(surf, fbo_pair);
                    return Err(GlesError::InvalidTexture(tid));
                }
            }
        } else {
            None
        };
        let stats = &mut self.stats;
        stats.draw_calls = stats.draw_calls.saturating_add(1);
        stats.vertices_submitted = stats.vertices_submitted.saturating_add(u64::from(count));
        stats.primitives_rasterized = stats.primitives_rasterized.saturating_add(1);

        if let Some(t) = tex {
            for py in vp.y..vp.y + vp.height {
                let v = (((py - vp.y) * t.height) / vp.height).min(t.height - 1);
                for px in vp.x..vp.x + vp.width {
                    let u = (((px - vp.x) * t.width) / vp.width).min(t.width - 1);
                    let t_off = ((v as usize) * (t.width as usize) + (u as usize)) * 4;
                    let src = [
                        (f32::from(t.rgba8[t_off]) / 255.0) * color_scale[0],
                        (f32::from(t.rgba8[t_off + 1]) / 255.0) * color_scale[1],
                        (f32::from(t.rgba8[t_off + 2]) / 255.0) * color_scale[2],
                        (f32::from(t.rgba8[t_off + 3]) / 255.0) * color_scale[3],
                    ];
                    if !cfg.blend_enabled
                        && cfg.scissor.is_none()
                        && !cfg.depth_test
                        && !cfg.stencil_test
                    {
                        let s_off = ((py as usize) * (surf.width as usize) + (px as usize)) * 4;
                        for c in 0..4 {
                            if cfg.color_mask[c] {
                                let modulated =
                                    (f32::from(t.rgba8[t_off + c]) * color_scale[c]).round();
                                surf.pixels[s_off + c] = modulated.clamp(0.0, 255.0) as u8;
                            }
                        }
                        stats.fragments_written = stats.fragments_written.saturating_add(1);
                    } else {
                        write_fragment(&mut surf, &cfg, stats, px, py, 0.0, src);
                    }
                }
            }
        } else {
            for py in vp.y..vp.y + vp.height {
                for px in vp.x..vp.x + vp.width {
                    write_fragment(&mut surf, &cfg, stats, px, py, 0.0, color_scale);
                }
            }
        }
        self.restore_active_target_surface(surf, fbo_pair);
        Ok(())
    }

    /// Indexed draw using the bound `ElementArrayBuffer` and enabled vertex attributes.
    pub fn draw_elements(
        &mut self,
        mode: DrawMode,
        count: u32,
        index_type: IndexType,
        byte_offset: usize,
    ) -> Result<(), GlesError> {
        let vp = self.viewport.ok_or(GlesError::NoSurface)?;
        let _ = self.active_target_dimensions()?;
        let prog_id = self.bound_program.ok_or(GlesError::NoProgramBound)?;
        let prog = self
            .programs
            .get(&prog_id)
            .ok_or(GlesError::InvalidProgram(prog_id))?;
        let pos_attr = self.attribs[0]
            .filter(|a| a.enabled)
            .ok_or(GlesError::NoVertexAttribEnabled)?;
        let vbo = self
            .buffers
            .get(&pos_attr.buffer)
            .ok_or(GlesError::InvalidBuffer(pos_attr.buffer))?;
        let ibo_id = self
            .bound_element_buffer
            .ok_or(GlesError::InvalidIndexBuffer)?;
        let ibo = self
            .buffers
            .get(&ibo_id)
            .ok_or(GlesError::InvalidBuffer(ibo_id))?;

        let elem_size = index_type.byte_size();
        let bytes_needed =
            (count as usize)
                .checked_mul(elem_size)
                .ok_or(GlesError::InvalidIndexRange {
                    offset: byte_offset,
                    count,
                    byte_len: ibo.bytes.len(),
                })?;
        let end = byte_offset
            .checked_add(bytes_needed)
            .ok_or(GlesError::InvalidIndexRange {
                offset: byte_offset,
                count,
                byte_len: ibo.bytes.len(),
            })?;
        if count == 0 || !byte_offset.is_multiple_of(elem_size) || end > ibo.bytes.len() {
            return Err(GlesError::InvalidIndexRange {
                offset: byte_offset,
                count,
                byte_len: ibo.bytes.len(),
            });
        }

        let mut indices = Vec::with_capacity(count as usize);
        let max_verts = vbo.bytes.len() / pos_attr.stride;
        for i in 0..count as usize {
            let off = byte_offset + i * elem_size;
            let idx = match index_type {
                IndexType::UnsignedByte => u32::from(ibo.bytes[off]),
                IndexType::UnsignedShort => {
                    u32::from(u16::from_le_bytes([ibo.bytes[off], ibo.bytes[off + 1]]))
                }
                IndexType::UnsignedInt => u32::from_le_bytes([
                    ibo.bytes[off],
                    ibo.bytes[off + 1],
                    ibo.bytes[off + 2],
                    ibo.bytes[off + 3],
                ]),
            };
            if idx as usize >= max_verts {
                return Err(GlesError::IndexOutOfBounds {
                    index: idx,
                    vertex_count: max_verts,
                });
            }
            indices.push(idx as usize);
        }

        let (u_color, mvp) = self.resolve_draw_uniforms(prog);
        let tex_id = self.bound_textures[self.active_texture_unit as usize];

        if let Some(fbo_id) = self.bound_framebuffer
            && let Some(fbo) = self.framebuffers.get(&fbo_id)
            && ((fbo.color_attachment.is_some() && fbo.color_attachment == tex_id)
                || (fbo.depth_tex.is_some() && fbo.depth_tex == tex_id))
        {
            return Err(GlesError::FramebufferIncomplete(
                FramebufferStatus::IncompleteAttachment,
            ));
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.draw_elements(mode, count, index_type, byte_offset)?;
        }

        self.stats.draw_calls = self.stats.draw_calls.saturating_add(1);
        self.stats.vertices_submitted = self
            .stats
            .vertices_submitted
            .saturating_add(u64::from(count));
        self.rasterize_primitive_list(mode, &indices, 0, vp, u_color, mvp, tex_id)
    }

    pub fn draw_arrays_instanced(
        &mut self,
        mode: DrawMode,
        first: u32,
        count: u32,
        instance_count: u32,
    ) -> Result<(), GlesError> {
        if instance_count == 0 {
            return Err(GlesError::InvalidDrawRange {
                first,
                count,
                vertex_count: 0,
            });
        }
        let vp = self.viewport.ok_or(GlesError::NoSurface)?;
        let _ = self.active_target_dimensions()?;
        let prog_id = self.bound_program.ok_or(GlesError::NoProgramBound)?;
        let prog = self
            .programs
            .get(&prog_id)
            .ok_or(GlesError::InvalidProgram(prog_id))?;
        let pos_attr = self.attribs[0]
            .filter(|a| a.enabled)
            .ok_or(GlesError::NoVertexAttribEnabled)?;
        let buf = self
            .buffers
            .get(&pos_attr.buffer)
            .ok_or(GlesError::InvalidBuffer(pos_attr.buffer))?;
        let max_verts = buf.bytes.len() / pos_attr.stride;
        let range_ok = count > 0
            && (first as usize)
                .checked_add(count as usize)
                .is_some_and(|end| end <= max_verts);
        if !range_ok {
            return Err(GlesError::InvalidDrawRange {
                first,
                count,
                vertex_count: max_verts,
            });
        }
        let (u_color, mvp) = self.resolve_draw_uniforms(prog);
        let tex_id = self.bound_textures[self.active_texture_unit as usize];
        if let Some(fbo_id) = self.bound_framebuffer
            && let Some(fbo) = self.framebuffers.get(&fbo_id)
            && ((fbo.color_attachment.is_some() && fbo.color_attachment == tex_id)
                || (fbo.depth_tex.is_some() && fbo.depth_tex == tex_id))
        {
            return Err(GlesError::FramebufferIncomplete(
                FramebufferStatus::IncompleteAttachment,
            ));
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.draw_arrays_instanced(mode, first, count, instance_count)?;
        }
        let indices: Vec<usize> = (first as usize..first as usize + count as usize).collect();
        self.stats.draw_calls = self.stats.draw_calls.saturating_add(1);
        self.stats.vertices_submitted = self
            .stats
            .vertices_submitted
            .saturating_add(u64::from(count).saturating_mul(u64::from(instance_count)));
        for inst in 0..instance_count {
            self.rasterize_primitive_list(mode, &indices, inst, vp, u_color, mvp, tex_id)?;
        }
        Ok(())
    }

    pub fn draw_elements_instanced(
        &mut self,
        mode: DrawMode,
        count: u32,
        index_type: IndexType,
        byte_offset: usize,
        instance_count: u32,
    ) -> Result<(), GlesError> {
        if instance_count == 0 {
            return Err(GlesError::InvalidDrawRange {
                first: 0,
                count,
                vertex_count: 0,
            });
        }
        let vp = self.viewport.ok_or(GlesError::NoSurface)?;
        let _ = self.active_target_dimensions()?;
        let prog_id = self.bound_program.ok_or(GlesError::NoProgramBound)?;
        let prog = self
            .programs
            .get(&prog_id)
            .ok_or(GlesError::InvalidProgram(prog_id))?;
        let pos_attr = self.attribs[0]
            .filter(|a| a.enabled)
            .ok_or(GlesError::NoVertexAttribEnabled)?;
        let vbo = self
            .buffers
            .get(&pos_attr.buffer)
            .ok_or(GlesError::InvalidBuffer(pos_attr.buffer))?;
        let ibo_id = self
            .bound_element_buffer
            .ok_or(GlesError::InvalidIndexBuffer)?;
        let ibo = self
            .buffers
            .get(&ibo_id)
            .ok_or(GlesError::InvalidBuffer(ibo_id))?;
        let elem_size = index_type.byte_size();
        let bytes_needed =
            (count as usize)
                .checked_mul(elem_size)
                .ok_or(GlesError::InvalidIndexRange {
                    offset: byte_offset,
                    count,
                    byte_len: ibo.bytes.len(),
                })?;
        let end = byte_offset
            .checked_add(bytes_needed)
            .ok_or(GlesError::InvalidIndexRange {
                offset: byte_offset,
                count,
                byte_len: ibo.bytes.len(),
            })?;
        if count == 0 || !byte_offset.is_multiple_of(elem_size) || end > ibo.bytes.len() {
            return Err(GlesError::InvalidIndexRange {
                offset: byte_offset,
                count,
                byte_len: ibo.bytes.len(),
            });
        }
        let mut indices = Vec::with_capacity(count as usize);
        let max_verts = vbo.bytes.len() / pos_attr.stride;
        for i in 0..count as usize {
            let off = byte_offset + i * elem_size;
            let idx = match index_type {
                IndexType::UnsignedByte => u32::from(ibo.bytes[off]),
                IndexType::UnsignedShort => {
                    u32::from(u16::from_le_bytes([ibo.bytes[off], ibo.bytes[off + 1]]))
                }
                IndexType::UnsignedInt => u32::from_le_bytes([
                    ibo.bytes[off],
                    ibo.bytes[off + 1],
                    ibo.bytes[off + 2],
                    ibo.bytes[off + 3],
                ]),
            };
            if idx as usize >= max_verts {
                return Err(GlesError::IndexOutOfBounds {
                    index: idx,
                    vertex_count: max_verts,
                });
            }
            indices.push(idx as usize);
        }
        let (u_color, mvp) = self.resolve_draw_uniforms(prog);
        let tex_id = self.bound_textures[self.active_texture_unit as usize];
        if let Some(fbo_id) = self.bound_framebuffer
            && let Some(fbo) = self.framebuffers.get(&fbo_id)
            && ((fbo.color_attachment.is_some() && fbo.color_attachment == tex_id)
                || (fbo.depth_tex.is_some() && fbo.depth_tex == tex_id))
        {
            return Err(GlesError::FramebufferIncomplete(
                FramebufferStatus::IncompleteAttachment,
            ));
        }
        if let Some(angle) = self.angle.as_mut() {
            angle.draw_elements_instanced(mode, count, index_type, byte_offset, instance_count)?;
        }
        self.stats.draw_calls = self.stats.draw_calls.saturating_add(1);
        self.stats.vertices_submitted = self
            .stats
            .vertices_submitted
            .saturating_add(u64::from(count).saturating_mul(u64::from(instance_count)));
        for inst in 0..instance_count {
            self.rasterize_primitive_list(mode, &indices, inst, vp, u_color, mvp, tex_id)?;
        }
        Ok(())
    }

    /// Read the software depth buffer snapshot (row-major `0.0..=1.0`) from the active target.
    pub fn read_depth_f32(&self, width: u32, height: u32) -> Result<Vec<f32>, GlesError> {
        let (target_w, target_h) = self.active_target_dimensions()?;
        if width != target_w || height != target_h {
            return Err(GlesError::InvalidDimensions { width, height });
        }
        if let Some(fbo_id) = self.bound_framebuffer {
            let fbo = self
                .framebuffers
                .get(&fbo_id)
                .ok_or(GlesError::InvalidFramebuffer(fbo_id))?;
            if let Some(dtid) = fbo.depth_tex {
                let dtex = self
                    .textures
                    .get(&dtid)
                    .ok_or(GlesError::FramebufferIncomplete(
                        FramebufferStatus::IncompleteAttachment,
                    ))?;
                return dtex
                    .depth_data
                    .clone()
                    .ok_or(GlesError::FramebufferIncomplete(
                        FramebufferStatus::IncompleteAttachment,
                    ));
            }
            if let Some(drid) = fbo.depth_rbo {
                let drbo =
                    self.renderbuffers
                        .get(&drid)
                        .ok_or(GlesError::FramebufferIncomplete(
                            FramebufferStatus::IncompleteAttachment,
                        ))?;
                return Ok(drbo.depth.clone());
            }
            let count = (target_w as usize) * (target_h as usize);
            return if fbo.depth.len() == count {
                Ok(fbo.depth.clone())
            } else {
                Ok(vec![1.0f32; count])
            };
        }
        let surf = self.surface.as_ref().ok_or(GlesError::NoSurface)?;
        Ok(surf.depth.clone())
    }

    /// Write the active `width * height * 4` RGBA8 render target (default surface or bound FBO)
    /// into `GuestMemory` at `dst_addr`.
    /// When an ANGLE D3D11 backend is attached, reads pixels directly from GPU via `glReadPixels`.
    pub fn read_pixels_rgba8(
        &self,
        mem: &mut GuestMemory,
        dst_addr: u64,
        width: u32,
        height: u32,
    ) -> Result<(), GlesError> {
        self.read_pixels_rgba8_from_binding(self.bound_framebuffer, mem, dst_addr, width, height)
    }

    fn read_pixels_rgba8_from_binding(
        &self,
        framebuffer: Option<u32>,
        mem: &mut GuestMemory,
        dst_addr: u64,
        width: u32,
        height: u32,
    ) -> Result<(), GlesError> {
        let (target_w, target_h) = self.framebuffer_dims(framebuffer)?;
        if width != target_w || height != target_h {
            return Err(GlesError::InvalidDimensions { width, height });
        }
        if let Some(fbo_id) = framebuffer {
            let fbo = self
                .framebuffers
                .get(&fbo_id)
                .ok_or(GlesError::InvalidFramebuffer(fbo_id))?;
            if fbo.color_attachment.is_none() && fbo.color_rbo.is_none() {
                return Err(GlesError::FramebufferIncomplete(
                    FramebufferStatus::IncompleteMissingAttachment,
                ));
            }
        }
        if let Some(angle) = self.angle.as_ref() {
            let gpu_pixels = angle.read_pixels_rgba8_vec(width, height)?;
            mem.write(dst_addr, &gpu_pixels)?;
            return Ok(());
        }
        if let Some(fbo_id) = framebuffer {
            let fbo = self
                .framebuffers
                .get(&fbo_id)
                .ok_or(GlesError::InvalidFramebuffer(fbo_id))?;
            if let Some(tex_id) = fbo.color_attachment {
                let tex = self
                    .textures
                    .get(&tex_id)
                    .ok_or(GlesError::FramebufferIncomplete(
                        FramebufferStatus::IncompleteAttachment,
                    ))?;
                mem.write(dst_addr, &tex.rgba8)?;
                return Ok(());
            }
            if let Some(rbo_id) = fbo.color_rbo {
                let rbo =
                    self.renderbuffers
                        .get(&rbo_id)
                        .ok_or(GlesError::FramebufferIncomplete(
                            FramebufferStatus::IncompleteAttachment,
                        ))?;
                mem.write(dst_addr, &rbo.rgba8)?;
                return Ok(());
            }
            return Err(GlesError::FramebufferIncomplete(
                FramebufferStatus::IncompleteMissingAttachment,
            ));
        }
        let surf = self.surface.as_ref().ok_or(GlesError::NoSurface)?;
        mem.write(dst_addr, &surf.pixels)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Optional runtime-loaded host ANGLE (D3D11) EGL 1.5 / GLES 3.0 backend
// ---------------------------------------------------------------------------

pub const DEFAULT_ANGLE_DIRS: &[&str] = &[r"C:\Program Files\Krita (x64)\bin"];

/// Discover candidate ANGLE DLL directories on this host (`A64_ANGLE_DIR`, then known defaults).
pub fn discover_angle_dir() -> Option<std::path::PathBuf> {
    if let Ok(env_dir) = std::env::var("A64_ANGLE_DIR") {
        let p = std::path::PathBuf::from(env_dir);
        if p.join("libEGL.dll").is_file() && p.join("libGLESv2.dll").is_file() {
            return Some(p);
        }
    }
    for dir in DEFAULT_ANGLE_DIRS {
        let p = std::path::PathBuf::from(dir);
        if p.join("libEGL.dll").is_file() && p.join("libGLESv2.dll").is_file() {
            return Some(p);
        }
    }
    None
}

/// Probe host ANGLE D3D11 availability without mutating global state.
pub fn probe_angle() -> Result<AngleProbeInfo, GlesError> {
    let backend = AngleBackend::load_default()?;
    Ok(backend.info().clone())
}

pub fn probe_angle_from_dir(dir: &Path) -> Result<AngleProbeInfo, GlesError> {
    let backend = AngleBackend::load_from_dir(dir)?;
    Ok(backend.info().clone())
}

/// Encode a bottom-up RGBA8 framebuffer (GL `glReadPixels` order) as an uncompressed 24-bit BGR BMP.
pub fn encode_framebuffer_bmp(
    width: u32,
    height: u32,
    rgba8_bottom_up: &[u8],
) -> Result<Vec<u8>, GlesError> {
    validate_surface_dims(width, height)?;
    let expected = (width as usize) * (height as usize) * 4;
    if rgba8_bottom_up.len() != expected {
        return Err(GlesError::InvalidDimensions { width, height });
    }
    let row_bytes = (width as usize) * 3;
    let row_stride = (row_bytes + 3) & !3;
    let pixel_bytes = row_stride * (height as usize);
    let file_size = 54 + pixel_bytes;
    let mut out = Vec::with_capacity(file_size);
    // BITMAPFILEHEADER (14 bytes)
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&(file_size as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&54u32.to_le_bytes());
    // BITMAPINFOHEADER (40 bytes)
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(width as i32).to_le_bytes());
    out.extend_from_slice(&(height as i32).to_le_bytes()); // positive = bottom-up
    out.extend_from_slice(&1u16.to_le_bytes()); // planes
    out.extend_from_slice(&24u16.to_le_bytes()); // bpp
    out.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    out.extend_from_slice(&(pixel_bytes as u32).to_le_bytes());
    out.extend_from_slice(&2835i32.to_le_bytes()); // 72 dpi X
    out.extend_from_slice(&2835i32.to_le_bytes()); // 72 dpi Y
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    let pad = [0u8; 3];
    let pad_len = row_stride - row_bytes;
    for y in 0..height as usize {
        for x in 0..width as usize {
            let off = (y * width as usize + x) * 4;
            out.push(rgba8_bottom_up[off + 2]); // B
            out.push(rgba8_bottom_up[off + 1]); // G
            out.push(rgba8_bottom_up[off]); // R
        }
        if pad_len > 0 {
            out.extend_from_slice(&pad[..pad_len]);
        }
    }
    Ok(out)
}

/// Encode a bottom-up RGBA8 framebuffer (GL `glReadPixels` order) as a top-down binary P6 PPM.
pub fn encode_framebuffer_ppm(
    width: u32,
    height: u32,
    rgba8_bottom_up: &[u8],
) -> Result<Vec<u8>, GlesError> {
    validate_surface_dims(width, height)?;
    let expected = (width as usize) * (height as usize) * 4;
    if rgba8_bottom_up.len() != expected {
        return Err(GlesError::InvalidDimensions { width, height });
    }
    let header = format!("P6\n{width} {height}\n255\n");
    let mut out = Vec::with_capacity(header.len() + (width as usize) * (height as usize) * 3);
    out.extend_from_slice(header.as_bytes());
    for y in (0..height as usize).rev() {
        for x in 0..width as usize {
            let off = (y * width as usize + x) * 4;
            out.push(rgba8_bottom_up[off]);
            out.push(rgba8_bottom_up[off + 1]);
            out.push(rgba8_bottom_up[off + 2]);
        }
    }
    Ok(out)
}

#[inline]
fn blend_pixel_rgba8(buf: &mut [u8], width: u32, x: i64, y: i64, rgba: [u8; 4]) {
    let off = ((y as usize) * (width as usize) + (x as usize)) * 4;
    if off + 4 > buf.len() || rgba[3] == 0 {
        return;
    }
    if rgba[3] == 255 {
        buf[off..off + 4].copy_from_slice(&rgba);
        return;
    }
    let a = u32::from(rgba[3]);
    let inv = 255 - a;
    for c in 0..3 {
        let dst = u32::from(buf[off + c]);
        let src = u32::from(rgba[c]);
        buf[off + c] = ((src * a + dst * inv + 127) / 255) as u8;
    }
    let dst_a = u32::from(buf[off + 3]);
    buf[off + 3] = (a + (dst_a * inv + 127) / 255).min(255) as u8;
}

/// Fill a clipped rectangle in a top-down RGBA8 UI buffer (`y=0` at top).
#[allow(clippy::too_many_arguments)]
pub fn fill_rect_rgba8(
    buf: &mut [u8],
    width: u32,
    height: u32,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    rgba: [u8; 4],
) {
    if width == 0 || height == 0 || w == 0 || h == 0 {
        return;
    }
    let x0 = i64::from(x).max(0);
    let y0 = i64::from(y).max(0);
    let x1 = (i64::from(x) + i64::from(w)).min(i64::from(width));
    let y1 = (i64::from(y) + i64::from(h)).min(i64::from(height));
    if x0 >= x1 || y0 >= y1 {
        return;
    }
    for py in y0..y1 {
        for px in x0..x1 {
            blend_pixel_rgba8(buf, width, px, py, rgba);
        }
    }
}

/// Draw a clipped rectangle outline in a top-down RGBA8 UI buffer (`y=0` at top).
/// Composite the outline once per covered pixel, including corners.
#[allow(clippy::too_many_arguments)]
pub fn stroke_rect_rgba8(
    buf: &mut [u8],
    width: u32,
    height: u32,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    thickness: u32,
    rgba: [u8; 4],
) {
    if w == 0 || h == 0 || thickness == 0 {
        return;
    }
    let t = i64::from(thickness.min(w).min(h));
    let left = i64::from(x);
    let top = i64::from(y);
    let right = left + i64::from(w);
    let bottom = top + i64::from(h);
    let x0 = left.max(0);
    let y0 = top.max(0);
    let x1 = right.min(i64::from(width));
    let y1 = bottom.min(i64::from(height));
    if x0 >= x1 || y0 >= y1 {
        return;
    }

    // Side spans meet but do not overlap when the outline fills a row.
    let left_end = (left + t).clamp(x0, x1);
    let right_start = (right - t).clamp(left_end, x1);
    for py in y0..y1 {
        let (first_end, second_start) = if py < top + t || py >= bottom - t {
            (x1, x1)
        } else {
            (left_end, right_start)
        };
        for px in (x0..first_end).chain(second_start..x1) {
            blend_pixel_rgba8(buf, width, px, py, rgba);
        }
    }
}

fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        ' ' => [0, 0, 0, 0, 0, 0, 0],
        '!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
        '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04],
        ':' => [0x00, 0x04, 0x00, 0x00, 0x04, 0x00, 0x00],
        '/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        '(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        ')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        '[' => [0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E],
        ']' => [0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E],
        '=' => [0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00],
        '+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        '%' => [0x18, 0x19, 0x02, 0x04, 0x08, 0x13, 0x03],
        ',' => [0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08],
        '|' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        '#' => [0x0A, 0x1F, 0x0A, 0x0A, 0x1F, 0x0A, 0x00],
        '@' => [0x0E, 0x11, 0x17, 0x15, 0x17, 0x10, 0x0E],
        '\'' => [0x04, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00],
        '"' => [0x0A, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00],
        '<' => [0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02],
        '>' => [0x08, 0x04, 0x02, 0x01, 0x02, 0x04, 0x08],
        ';' => [0x00, 0x04, 0x00, 0x00, 0x04, 0x04, 0x08],
        '*' => [0x00, 0x04, 0x15, 0x0E, 0x15, 0x04, 0x00],
        '&' => [0x0C, 0x12, 0x14, 0x08, 0x15, 0x12, 0x0D],
        '?' => [0x0E, 0x11, 0x01, 0x06, 0x04, 0x00, 0x04],
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F],
        '3' => [0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x11, 0x19, 0x15, 0x13, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        _ => [0x0E, 0x11, 0x01, 0x06, 0x04, 0x00, 0x04], // '?'
    }
}

/// Draw crisp 5x7 ASCII bitmap text into a top-down RGBA8 UI buffer (`y=0` at top).
#[allow(clippy::too_many_arguments)]
pub fn draw_text_rgba8(
    buf: &mut [u8],
    width: u32,
    height: u32,
    x: i32,
    y: i32,
    scale: u32,
    text: &str,
    rgba: [u8; 4],
) {
    if scale == 0 || width == 0 || height == 0 {
        return;
    }
    let s = scale as i32;
    let mut cx = x;
    let mut cy = y;
    for ch in text.chars() {
        if ch == '\n' {
            cx = x;
            cy = cy.saturating_add(8 * s);
            continue;
        }
        let rows = glyph_5x7(ch);
        for (ry, row_bits) in rows.iter().enumerate() {
            for rx in 0..5u32 {
                if (row_bits & (1u8 << (4 - rx))) != 0 {
                    fill_rect_rgba8(
                        buf,
                        width,
                        height,
                        cx.saturating_add((rx * scale) as i32),
                        cy.saturating_add((ry as u32 * scale) as i32),
                        scale,
                        scale,
                        rgba,
                    );
                }
            }
        }
        cx = cx.saturating_add(6 * s);
    }
}

/// 5x7 mixed-case glyph bitmap (row 0 = top, bit 4 = left). Lowercase glyphs include
/// readable x-height and descenders (`g`, `j`, `p`, `q`, `y`).
fn glyph_mixed_5x7(ch: char) -> [u8; 7] {
    match ch {
        'a' => [0x00, 0x00, 0x0E, 0x01, 0x0F, 0x11, 0x0F],
        'b' => [0x10, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x1E],
        'c' => [0x00, 0x00, 0x0E, 0x11, 0x10, 0x11, 0x0E],
        'd' => [0x01, 0x01, 0x0F, 0x11, 0x11, 0x11, 0x0F],
        'e' => [0x00, 0x00, 0x0E, 0x11, 0x1F, 0x10, 0x0E],
        'f' => [0x06, 0x08, 0x1E, 0x08, 0x08, 0x08, 0x08],
        'g' => [0x00, 0x0F, 0x11, 0x11, 0x0F, 0x01, 0x0E],
        'h' => [0x10, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x11],
        'i' => [0x04, 0x00, 0x0C, 0x04, 0x04, 0x04, 0x0E],
        'j' => [0x02, 0x00, 0x06, 0x02, 0x02, 0x12, 0x0C],
        'k' => [0x10, 0x10, 0x12, 0x14, 0x18, 0x14, 0x12],
        'l' => [0x0C, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'm' => [0x00, 0x00, 0x1A, 0x15, 0x15, 0x11, 0x11],
        'n' => [0x00, 0x00, 0x1E, 0x11, 0x11, 0x11, 0x11],
        'o' => [0x00, 0x00, 0x0E, 0x11, 0x11, 0x11, 0x0E],
        'p' => [0x00, 0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10],
        'q' => [0x00, 0x0F, 0x11, 0x11, 0x0F, 0x01, 0x01],
        'r' => [0x00, 0x00, 0x16, 0x19, 0x10, 0x10, 0x10],
        's' => [0x00, 0x00, 0x0F, 0x10, 0x0E, 0x01, 0x1E],
        't' => [0x08, 0x08, 0x1E, 0x08, 0x08, 0x09, 0x06],
        'u' => [0x00, 0x00, 0x11, 0x11, 0x11, 0x13, 0x0D],
        'v' => [0x00, 0x00, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'w' => [0x00, 0x00, 0x11, 0x11, 0x15, 0x15, 0x0A],
        'x' => [0x00, 0x00, 0x11, 0x0A, 0x04, 0x0A, 0x11],
        'y' => [0x00, 0x11, 0x11, 0x0F, 0x01, 0x11, 0x0E],
        'z' => [0x00, 0x00, 0x1F, 0x02, 0x04, 0x08, 0x1F],
        other => glyph_5x7(other),
    }
}

/// Measure pixel width of `draw_mixed_text_rgba8` output.
pub fn measure_mixed_text_px(text: &str, scale: u32) -> i32 {
    let n = text.chars().count();
    if n == 0 || scale == 0 {
        return 0;
    }
    ((n * 6).saturating_sub(1) * scale as usize) as i32
}

/// Draw crisp mixed-case 5x7 ASCII bitmap text into a top-down RGBA8 buffer.
#[allow(clippy::too_many_arguments)]
pub fn draw_mixed_text_rgba8(
    buf: &mut [u8],
    width: u32,
    height: u32,
    x: i32,
    y: i32,
    scale: u32,
    text: &str,
    rgba: [u8; 4],
) {
    if scale == 0 || width == 0 || height == 0 {
        return;
    }
    let s = scale as i32;
    let mut cx = x;
    let mut cy = y;
    for ch in text.chars() {
        if ch == '\n' {
            cx = x;
            cy = cy.saturating_add(9 * s);
            continue;
        }
        let rows = glyph_mixed_5x7(ch);
        for (ry, row_bits) in rows.iter().enumerate() {
            for rx in 0..5u32 {
                if (row_bits & (1u8 << (4 - rx))) != 0 {
                    fill_rect_rgba8(
                        buf,
                        width,
                        height,
                        cx.saturating_add((rx * scale) as i32),
                        cy.saturating_add((ry as u32 * scale) as i32),
                        scale,
                        scale,
                        rgba,
                    );
                }
            }
        }
        cx = cx.saturating_add(6 * s);
    }
}

fn rounded_rect_sdf(px: f32, py: f32, x: f32, y: f32, w: f32, h: f32, r: f32) -> f32 {
    let hw = w * 0.5;
    let hh = h * 0.5;
    let cx = x + hw;
    let cy = y + hh;
    let qx = (px - cx).abs() - (hw - r);
    let qy = (py - cy).abs() - (hh - r);
    let ox = qx.max(0.0);
    let oy = qy.max(0.0);
    (ox * ox + oy * oy).sqrt() + qx.max(qy).min(0.0) - r
}

/// Draw an anti-aliased rounded rectangle fill in a top-down RGBA8 buffer.
#[allow(clippy::too_many_arguments)]
pub fn fill_rounded_rect_rgba8(
    buf: &mut [u8],
    width: u32,
    height: u32,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    radius: f32,
    rgba: [u8; 4],
) {
    if width == 0 || height == 0 || w == 0 || h == 0 || rgba[3] == 0 {
        return;
    }
    let r = radius.clamp(0.0, (w.min(h) as f32) * 0.5);
    if r < 0.5 {
        fill_rect_rgba8(buf, width, height, x, y, w, h, rgba);
        return;
    }
    let x0 = i64::from(x).max(0);
    let y0 = i64::from(y).max(0);
    let x1 = (i64::from(x) + i64::from(w)).min(i64::from(width));
    let y1 = (i64::from(y) + i64::from(h)).min(i64::from(height));
    let fx = x as f32;
    let fy = y as f32;
    let fw = w as f32;
    let fh = h as f32;
    for py in y0..y1 {
        let pfy = py as f32 + 0.5;
        for px in x0..x1 {
            let pfx = px as f32 + 0.5;
            let d = rounded_rect_sdf(pfx, pfy, fx, fy, fw, fh, r);
            let cov = (0.5 - d).clamp(0.0, 1.0);
            if cov > 0.0 {
                let a = (f32::from(rgba[3]) * cov).round() as u8;
                if a > 0 {
                    blend_pixel_rgba8(buf, width, px, py, [rgba[0], rgba[1], rgba[2], a]);
                }
            }
        }
    }
}

/// Draw an anti-aliased rounded rectangle border in a top-down RGBA8 buffer.
#[allow(clippy::too_many_arguments)]
pub fn stroke_rounded_rect_rgba8(
    buf: &mut [u8],
    width: u32,
    height: u32,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    radius: f32,
    thickness: f32,
    rgba: [u8; 4],
) {
    if width == 0 || height == 0 || w == 0 || h == 0 || thickness <= 0.0 || rgba[3] == 0 {
        return;
    }
    let r = radius.clamp(0.0, (w.min(h) as f32) * 0.5);
    let x0 = i64::from(x).max(0);
    let y0 = i64::from(y).max(0);
    let x1 = (i64::from(x) + i64::from(w)).min(i64::from(width));
    let y1 = (i64::from(y) + i64::from(h)).min(i64::from(height));
    let fx = x as f32;
    let fy = y as f32;
    let fw = w as f32;
    let fh = h as f32;
    for py in y0..y1 {
        let pfy = py as f32 + 0.5;
        for px in x0..x1 {
            let pfx = px as f32 + 0.5;
            let d = rounded_rect_sdf(pfx, pfy, fx, fy, fw, fh, r);
            if d <= 0.5 && d >= -thickness - 0.5 {
                let outer = (0.5 - d).clamp(0.0, 1.0);
                let inner = (d + thickness + 0.5).clamp(0.0, 1.0);
                let cov = outer.min(inner);
                if cov > 0.0 {
                    let a = (f32::from(rgba[3]) * cov).round() as u8;
                    if a > 0 {
                        blend_pixel_rgba8(buf, width, px, py, [rgba[0], rgba[1], rgba[2], a]);
                    }
                }
            }
        }
    }
}

/// Blit a top-down RGBA8 bitmap scaled to fit `(x, y, w, h)` with optional RGBA tint multiplication.
#[allow(clippy::too_many_arguments)]
pub fn blit_bitmap_rgba8(
    buf: &mut [u8],
    width: u32,
    height: u32,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    src_rgba: &[u8],
    src_w: u32,
    src_h: u32,
    tint: Option<[u8; 4]>,
) {
    if width == 0
        || height == 0
        || w == 0
        || h == 0
        || src_w == 0
        || src_h == 0
        || src_rgba.len() < (src_w as usize) * (src_h as usize) * 4
    {
        return;
    }
    let scale = (w as f32 / src_w as f32).min(h as f32 / src_h as f32);
    let dw = (src_w as f32 * scale).round().max(1.0) as i32;
    let dh = (src_h as f32 * scale).round().max(1.0) as i32;
    let ox = x + (w as i32 - dw) / 2;
    let oy = y + (h as i32 - dh) / 2;
    let x0 = i64::from(ox).max(0);
    let y0 = i64::from(oy).max(0);
    let x1 = (i64::from(ox) + i64::from(dw)).min(i64::from(width));
    let y1 = (i64::from(oy) + i64::from(dh)).min(i64::from(height));
    for py in y0..y1 {
        let sy = (((py - i64::from(oy)) as f32 + 0.5) * src_h as f32 / dh as f32)
            .clamp(0.0, (src_h - 1) as f32) as usize;
        for px in x0..x1 {
            let sx = (((px - i64::from(ox)) as f32 + 0.5) * src_w as f32 / dw as f32)
                .clamp(0.0, (src_w - 1) as f32) as usize;
            let off = (sy * src_w as usize + sx) * 4;
            let mut r = src_rgba[off];
            let mut g = src_rgba[off + 1];
            let mut b = src_rgba[off + 2];
            let mut a = src_rgba[off + 3];
            if let Some(t) = tint {
                r = ((u16::from(r) * u16::from(t[0])) / 255) as u8;
                g = ((u16::from(g) * u16::from(t[1])) / 255) as u8;
                b = ((u16::from(b) * u16::from(t[2])) / 255) as u8;
                a = ((u16::from(a) * u16::from(t[3])) / 255) as u8;
            }
            if a > 0 {
                blend_pixel_rgba8(buf, width, px, py, [r, g, b, a]);
            }
        }
    }
}

/// Standard Android & browser procedural icon glyphs for controls without static XML bitmaps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RichIconKind {
    Back,
    Forward,
    Home,
    Recents,
    Search,
    Shield,
    MenuDots,
    TabsBadge,
    Reload,
    Close,
    Lock,
    Plus,
}

fn draw_line_rgba8(
    buf: &mut [u8],
    width: u32,
    height: u32,
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
    radius: f32,
    rgba: [u8; 4],
) {
    let dx = x1 - x0;
    let dy = y1 - y0;
    let len2 = dx * dx + dy * dy;
    let minx = (x0.min(x1) - radius - 1.0).max(0.0) as i64;
    let maxx = (x0.max(x1) + radius + 1.0).min(width as f32 - 1.0) as i64;
    let miny = (y0.min(y1) - radius - 1.0).max(0.0) as i64;
    let maxy = (y0.max(y1) + radius + 1.0).min(height as f32 - 1.0) as i64;
    for py in miny..=maxy {
        let fy = py as f32 + 0.5;
        for px in minx..=maxx {
            let fx = px as f32 + 0.5;
            let t = if len2 > 1e-5 {
                (((fx - x0) * dx + (fy - y0) * dy) / len2).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let dist = ((fx - (x0 + t * dx)).powi(2) + (fy - (y0 + t * dy)).powi(2)).sqrt();
            let cov = (radius + 0.5 - dist).clamp(0.0, 1.0);
            if cov > 0.0 {
                let a = (f32::from(rgba[3]) * cov).round() as u8;
                if a > 0 {
                    blend_pixel_rgba8(buf, width, px, py, [rgba[0], rgba[1], rgba[2], a]);
                }
            }
        }
    }
}

/// Draw a crisp procedural icon centered inside `(cx, cy)` with approximate box size `size`.
#[allow(clippy::too_many_arguments)]
pub fn draw_semantic_icon_rgba8(
    buf: &mut [u8],
    width: u32,
    height: u32,
    kind: RichIconKind,
    cx: i32,
    cy: i32,
    size: u32,
    rgba: [u8; 4],
) {
    let s = (size as f32).max(8.0);
    let r = (s * 0.08).max(0.8);
    let fx = cx as f32;
    let fy = cy as f32;
    let h = s * 0.36;
    match kind {
        RichIconKind::Back => {
            draw_line_rgba8(
                buf,
                width,
                height,
                fx + h * 0.4,
                fy - h,
                fx - h * 0.6,
                fy,
                r,
                rgba,
            );
            draw_line_rgba8(
                buf,
                width,
                height,
                fx - h * 0.6,
                fy,
                fx + h * 0.4,
                fy + h,
                r,
                rgba,
            );
        }
        RichIconKind::Forward => {
            draw_line_rgba8(
                buf,
                width,
                height,
                fx - h * 0.4,
                fy - h,
                fx + h * 0.6,
                fy,
                r,
                rgba,
            );
            draw_line_rgba8(
                buf,
                width,
                height,
                fx + h * 0.6,
                fy,
                fx - h * 0.4,
                fy + h,
                r,
                rgba,
            );
        }
        RichIconKind::Home => {
            stroke_rounded_rect_rgba8(
                buf,
                width,
                height,
                cx - (h * 0.85) as i32,
                cy - (h * 0.85) as i32,
                (h * 1.7) as u32,
                (h * 1.7) as u32,
                h,
                r * 1.4,
                rgba,
            );
        }
        RichIconKind::Recents => {
            stroke_rounded_rect_rgba8(
                buf,
                width,
                height,
                cx - (h * 0.85) as i32,
                cy - (h * 0.85) as i32,
                (h * 1.7) as u32,
                (h * 1.7) as u32,
                2.0,
                r * 1.3,
                rgba,
            );
        }
        RichIconKind::Search => {
            let cr = (h * 0.62) as i32;
            stroke_rounded_rect_rgba8(
                buf,
                width,
                height,
                cx - cr - 1,
                cy - cr - 1,
                (cr * 2) as u32,
                (cr * 2) as u32,
                cr as f32,
                r * 1.2,
                rgba,
            );
            draw_line_rgba8(
                buf,
                width,
                height,
                fx + h * 0.35,
                fy + h * 0.35,
                fx + h * 0.95,
                fy + h * 0.95,
                r,
                rgba,
            );
        }
        RichIconKind::Shield => {
            let top = fy - h * 0.95;
            let mid = fy + h * 0.1;
            let bot = fy + h * 0.95;
            let w = h * 0.78;
            draw_line_rgba8(
                buf,
                width,
                height,
                fx - w,
                top + 1.0,
                fx + w,
                top + 1.0,
                r,
                rgba,
            );
            draw_line_rgba8(
                buf,
                width,
                height,
                fx - w,
                top + 1.0,
                fx - w * 0.85,
                mid,
                r,
                rgba,
            );
            draw_line_rgba8(
                buf,
                width,
                height,
                fx + w,
                top + 1.0,
                fx + w * 0.85,
                mid,
                r,
                rgba,
            );
            draw_line_rgba8(buf, width, height, fx - w * 0.85, mid, fx, bot, r, rgba);
            draw_line_rgba8(buf, width, height, fx + w * 0.85, mid, fx, bot, r, rgba);
        }
        RichIconKind::MenuDots => {
            for dy in [-h * 0.75, 0.0, h * 0.75] {
                fill_rounded_rect_rgba8(
                    buf,
                    width,
                    height,
                    (fx - r * 1.2) as i32,
                    (fy + dy - r * 1.2) as i32,
                    (r * 2.4).max(2.0) as u32,
                    (r * 2.4).max(2.0) as u32,
                    r * 1.2,
                    rgba,
                );
            }
        }
        RichIconKind::TabsBadge => {
            let bw = (h * 1.8) as u32;
            stroke_rounded_rect_rgba8(
                buf,
                width,
                height,
                cx - (bw / 2) as i32,
                cy - (bw / 2) as i32,
                bw,
                bw,
                2.5,
                r * 1.2,
                rgba,
            );
            draw_mixed_text_rgba8(buf, width, height, cx - 2, cy - 3, 1, "1", rgba);
        }
        RichIconKind::Reload => {
            let bw = (h * 1.7) as u32;
            stroke_rounded_rect_rgba8(
                buf,
                width,
                height,
                cx - (bw / 2) as i32,
                cy - (bw / 2) as i32,
                bw,
                bw,
                bw as f32 * 0.5,
                r * 1.2,
                rgba,
            );
        }
        RichIconKind::Close => {
            draw_line_rgba8(
                buf,
                width,
                height,
                fx - h * 0.7,
                fy - h * 0.7,
                fx + h * 0.7,
                fy + h * 0.7,
                r,
                rgba,
            );
            draw_line_rgba8(
                buf,
                width,
                height,
                fx + h * 0.7,
                fy - h * 0.7,
                fx - h * 0.7,
                fy + h * 0.7,
                r,
                rgba,
            );
        }
        RichIconKind::Lock => {
            let bw = (h * 1.4) as u32;
            let bh = (h * 1.1) as u32;
            fill_rounded_rect_rgba8(
                buf,
                width,
                height,
                cx - (bw / 2) as i32,
                cy - 1,
                bw,
                bh,
                2.0,
                rgba,
            );
            let sw = (h * 0.85) as u32;
            stroke_rounded_rect_rgba8(
                buf,
                width,
                height,
                cx - (sw / 2) as i32,
                cy - (h * 0.85) as i32,
                sw,
                (h * 0.9) as u32,
                sw as f32 * 0.5,
                r,
                rgba,
            );
        }
        RichIconKind::Plus => {
            draw_line_rgba8(
                buf,
                width,
                height,
                fx - h * 0.75,
                fy,
                fx + h * 0.75,
                fy,
                r,
                rgba,
            );
            draw_line_rgba8(
                buf,
                width,
                height,
                fx,
                fy - h * 0.75,
                fx,
                fy + h * 0.75,
                r,
                rgba,
            );
        }
    }
}

/// Declarative UI rectangle + border + 5x7 ASCII label for top-down RGBA8 rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiBox {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    pub bg_rgba: [u8; 4],
    pub border_rgba: [u8; 4],
    pub label: String,
    pub text_rgba: [u8; 4],
}

/// Replace the complete pixels within `width × height` with `clear_rgba`, then render
/// each clipped `UiBox` with a 1px border and 5x7 label. Bytes outside the frame or in
/// an incomplete pixel are left unchanged.
pub fn render_ui_boxes_rgba8(
    rgba: &mut [u8],
    width: u32,
    height: u32,
    clear_rgba: [u8; 4],
    boxes: &[UiBox],
) {
    if width == 0 || height == 0 {
        return;
    }
    // Clearing replaces pixels; box layers below still alpha-blend.
    let pixels = usize::try_from(u64::from(width) * u64::from(height)).unwrap_or(usize::MAX);
    for pixel in rgba.chunks_exact_mut(4).take(pixels) {
        pixel.copy_from_slice(&clear_rgba);
    }
    for b in boxes {
        if b.w <= 0 || b.h <= 0 {
            continue;
        }
        let bw = b.w as u32;
        let bh = b.h as u32;
        fill_rect_rgba8(rgba, width, height, b.x, b.y, bw, bh, b.bg_rgba);
        stroke_rect_rgba8(rgba, width, height, b.x, b.y, bw, bh, 1, b.border_rgba);
        if !b.label.is_empty() && bh >= 9 {
            let text_w = b.label.chars().count().saturating_mul(6).saturating_sub(1) as i32;
            let tx = if text_w < b.w - 4 {
                b.x.saturating_add((b.w - text_w) / 2)
            } else {
                b.x.saturating_add(3)
            };
            let ty = b.y.saturating_add((b.h - 7) / 2);
            draw_text_rgba8(rgba, width, height, tx, ty, 1, &b.label, b.text_rgba);
        }
    }
}

/// Draw a clipped progress/loading ring with a rotating 240-degree sweep arc (`phase_rad`).
/// Uses top-down RGBA8 coordinates (`y=0` at top).
#[allow(clippy::too_many_arguments)]
pub fn draw_spinner_rgba8(
    buf: &mut [u8],
    width: u32,
    height: u32,
    cx: i32,
    cy: i32,
    radius: f32,
    thickness: f32,
    phase_rad: f32,
    track_rgba: [u8; 4],
    arc_rgba: [u8; 4],
) {
    if width == 0
        || height == 0
        || !radius.is_finite()
        || !thickness.is_finite()
        || !phase_rad.is_finite()
        || radius <= 0.0
        || thickness <= 0.0
    {
        return;
    }
    let half_t = thickness * 0.5;
    let r_in = (radius - half_t).max(0.0);
    let r_out = radius + half_t;
    let r_in_sq = r_in * r_in;
    let r_out_sq = r_out * r_out;
    let pad = r_out.ceil() as i64 + 1;
    let x0 = (i64::from(cx) - pad).max(0);
    let y0 = (i64::from(cy) - pad).max(0);
    let x1 = (i64::from(cx) + pad + 1).min(i64::from(width));
    let y1 = (i64::from(cy) + pad + 1).min(i64::from(height));
    let tau = std::f32::consts::TAU;
    let sweep = tau * (2.0 / 3.0);
    let start = phase_rad.rem_euclid(tau);
    for py in y0..y1 {
        let dy = (py as f32 + 0.5) - cy as f32;
        for px in x0..x1 {
            let dx = (px as f32 + 0.5) - cx as f32;
            let d2 = dx * dx + dy * dy;
            if d2 < r_in_sq || d2 > r_out_sq {
                continue;
            }
            let ang = dy.atan2(dx).rem_euclid(tau);
            let rel = (ang - start).rem_euclid(tau);
            let color = if rel <= sweep { arc_rgba } else { track_rgba };
            blend_pixel_rgba8(buf, width, px, py, color);
        }
    }
}

#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
mod angle_host {
    use super::*;
    use std::ffi::{CStr, CString, OsStr, c_char, c_void};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};

    type Handle = *mut c_void;

    static HIDDEN_WND_SEQ: AtomicU64 = AtomicU64::new(1);

    // ANGLE returns a shared D3D11 EGLDisplay per process for identical attributes,
    // and Krita's ANGLE 2.1.0 D3D11 build is not safe under concurrent cross-thread
    // access to the shared display/device. Serialize all EGL/GLES ops and display
    // init/terminate under one process-wide lock, and re-bind per-backend context
    // via `acquire_current()` when switching contexts.
    static ACTIVE_ANGLE_DISPLAYS: Mutex<usize> = Mutex::new(0);

    fn lock_display_refcount() -> std::sync::MutexGuard<'static, usize> {
        ACTIVE_ANGLE_DISPLAYS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    const LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR: u32 = 0x0000_0100;
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

    const EGL_NONE: i32 = 0x3038;
    const EGL_SUCCESS: i32 = 0x3000;
    const EGL_OPENGL_ES_API: u32 = 0x30A0;
    const EGL_PLATFORM_ANGLE_ANGLE: u32 = 0x3202;
    const EGL_PLATFORM_ANGLE_TYPE_ANGLE: i32 = 0x3203;
    const EGL_PLATFORM_ANGLE_TYPE_D3D11_ANGLE: i32 = 0x3208;
    const EGL_PLATFORM_ANGLE_DEVICE_TYPE_ANGLE: i32 = 0x3209;
    const EGL_PLATFORM_ANGLE_DEVICE_TYPE_HARDWARE_ANGLE: i32 = 0x320A;
    const EGL_WIDTH: i32 = 0x3057;
    const EGL_HEIGHT: i32 = 0x3056;
    const EGL_DRAW: i32 = 0x3059;
    const EGL_SURFACE_TYPE: i32 = 0x3033;
    const EGL_PBUFFER_BIT: i32 = 0x0001;
    const EGL_WINDOW_BIT: i32 = 0x0004;
    const EGL_RENDERABLE_TYPE: i32 = 0x3040;
    const EGL_OPENGL_ES3_BIT: i32 = 0x0040;
    const EGL_RED_SIZE: i32 = 0x3024;
    const EGL_GREEN_SIZE: i32 = 0x3023;
    const EGL_BLUE_SIZE: i32 = 0x3022;
    const EGL_ALPHA_SIZE: i32 = 0x3021;
    const EGL_DEPTH_SIZE: i32 = 0x3025;
    const EGL_STENCIL_SIZE: i32 = 0x3026;
    const EGL_SAMPLE_BUFFERS: i32 = 0x3032;
    const EGL_SAMPLES: i32 = 0x3031;
    const EGL_CONTEXT_CLIENT_VERSION: i32 = 0x3098;

    const GL_VENDOR: u32 = 0x1F00;
    const GL_RENDERER: u32 = 0x1F01;
    const GL_VERSION: u32 = 0x1F02;
    const GL_SHADING_LANGUAGE_VERSION: u32 = 0x8B8C;
    const GL_MAJOR_VERSION: u32 = 0x821B;
    const GL_MINOR_VERSION: u32 = 0x821C;
    const GL_COMPILE_STATUS: u32 = 0x8B81;
    const GL_LINK_STATUS: u32 = 0x8B82;
    const GL_STATIC_DRAW: u32 = 0x88E4;
    const GL_FLOAT: u32 = 0x1406;
    const GL_RGBA: u32 = 0x1908;
    const GL_UNSIGNED_BYTE: u32 = 0x1401;
    const GL_UNSIGNED_SHORT: u32 = 0x1403;
    const GL_UNSIGNED_INT: u32 = 0x1405;
    const GL_DEPTH_COMPONENT: u32 = 0x1902;
    const GL_DEPTH_COMPONENT16: u32 = 0x81A5;
    const GL_DEPTH_COMPONENT24: u32 = 0x81A6;
    const GL_TEXTURE_2D: u32 = 0x0DE1;
    const GL_TEXTURE0: u32 = 0x84C0;
    const GL_TEXTURE_MIN_FILTER: u32 = 0x2801;
    const GL_TEXTURE_MAG_FILTER: u32 = 0x2800;
    const GL_TEXTURE_WRAP_S: u32 = 0x2802;
    const GL_TEXTURE_WRAP_T: u32 = 0x2803;
    const GL_SCISSOR_TEST: u32 = 0x0C11;
    const GL_BLEND: u32 = 0x0BE2;
    const GL_CULL_FACE: u32 = 0x0B44;
    const GL_DEPTH_TEST: u32 = 0x0B71;
    const GL_POLYGON_OFFSET_FILL: u32 = 0x8037;
    const GL_STENCIL_TEST: u32 = 0x0B90;
    const GL_DITHER: u32 = 0x0BD0;
    const GL_COLOR_BUFFER_BIT: u32 = 0x4000;
    const GL_DEPTH_BUFFER_BIT: u32 = 0x0100;
    const GL_STENCIL_BUFFER_BIT: u32 = 0x0400;
    const GL_PACK_ALIGNMENT: u32 = 0x0D05;
    const GL_UNPACK_ALIGNMENT: u32 = 0x0CF5;
    const GL_FRAMEBUFFER: u32 = 0x8D40;
    const GL_RENDERBUFFER: u32 = 0x8D41;
    const GL_PIXEL_PACK_BUFFER: u32 = 0x88EB;
    const GL_PIXEL_UNPACK_BUFFER: u32 = 0x88EC;
    const GL_MAP_READ_BIT: u32 = 0x0001;

    const WS_POPUP: u32 = 0x8000_0000;
    const WS_CAPTION: u32 = 0x00C0_0000;
    const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
    const WS_MAXIMIZEBOX: u32 = 0x0001_0000;
    const GWL_STYLE: i32 = -16;
    const WS_VISIBLE: u32 = 0x1000_0000;
    const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
    const WS_EX_NOACTIVATE: u32 = 0x0800_0000;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const PM_REMOVE: u32 = 0x0001;
    const WM_SIZE: u32 = 0x0005;
    const WM_CLOSE: u32 = 0x0010;
    const WM_GETMINMAXINFO: u32 = 0x0024;
    const WM_KEYDOWN: u32 = 0x0100;
    const WM_KEYUP: u32 = 0x0101;
    const WM_CHAR: u32 = 0x0102;
    const WM_DEADCHAR: u32 = 0x0103;
    const VK_SHIFT: i32 = 0x10;
    const VK_CONTROL: i32 = 0x11;
    const VK_MENU: i32 = 0x12;
    const VK_PACKET: u32 = 0xE7;
    const MAPVK_VK_TO_CHAR: u32 = 2;
    const WM_MOUSEMOVE: u32 = 0x0200;
    const WM_LBUTTONDOWN: u32 = 0x0201;
    const WM_LBUTTONUP: u32 = 0x0202;
    const MK_LBUTTON: usize = 0x0001;

    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct Msg {
        hwnd: Handle,
        message: u32,
        wparam: usize,
        lparam: isize,
        time: u32,
        pt: Point,
        l_private: u32,
    }

    #[repr(C)]
    struct MinMaxInfo {
        pt_reserved: Point,
        pt_max_size: Point,
        pt_max_position: Point,
        pt_min_track_size: Point,
        pt_max_track_size: Point,
    }

    enum QueuedWinEvent {
        Close,
        Resize(u32, u32),
        Input(InputEvent),
    }

    static WIN_EVENT_QUEUE: Mutex<VecDeque<(usize, QueuedWinEvent)>> = Mutex::new(VecDeque::new());

    fn push_win_event(hwnd: Handle, ev: QueuedWinEvent) {
        let mut q = WIN_EVENT_QUEUE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.len() < 1024 {
            q.push_back((hwnd as usize, ev));
        }
    }

    unsafe extern "system" fn a64_wnd_proc(
        hwnd: Handle,
        msg: u32,
        wparam: usize,
        lparam: isize,
    ) -> isize {
        let lo_i16 = |lp: isize| (lp & 0xFFFF) as u16 as i16 as f32;
        let hi_i16 = |lp: isize| ((lp >> 16) & 0xFFFF) as u16 as i16 as f32;
        match msg {
            WM_CLOSE => {
                push_win_event(hwnd, QueuedWinEvent::Close);
                0
            }
            WM_GETMINMAXINFO => {
                let res = unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
                if lparam != 0
                    && ((unsafe { GetWindowLongW(hwnd, GWL_STYLE) } as u32) & WS_CAPTION) != 0
                {
                    let mut max_rect = Rect {
                        left: 0,
                        top: 0,
                        right: MAX_SURFACE_DIM as i32,
                        bottom: MAX_SURFACE_DIM as i32,
                    };
                    unsafe {
                        AdjustWindowRectEx(
                            &mut max_rect,
                            WS_OVERLAPPEDWINDOW & !WS_MAXIMIZEBOX,
                            0,
                            0,
                        );
                        let mmi = &mut *(lparam as *mut MinMaxInfo);
                        let max_w = max_rect.right - max_rect.left;
                        let max_h = max_rect.bottom - max_rect.top;
                        mmi.pt_max_track_size.x = max_w;
                        mmi.pt_max_track_size.y = max_h;
                        mmi.pt_max_size.x = max_w;
                        mmi.pt_max_size.y = max_h;
                    }
                }
                res
            }
            WM_SIZE => {
                let w = (lparam & 0xFFFF) as u32;
                let h = ((lparam >> 16) & 0xFFFF) as u32;
                if w > 0 && h > 0 {
                    push_win_event(hwnd, QueuedWinEvent::Resize(w, h));
                }
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
            WM_LBUTTONDOWN => {
                push_win_event(
                    hwnd,
                    QueuedWinEvent::Input(InputEvent::Touch {
                        action: TouchAction::Down,
                        pointer_id: 0,
                        x: lo_i16(lparam),
                        y: hi_i16(lparam),
                        timestamp_ns: 0,
                    }),
                );
                0
            }
            WM_MOUSEMOVE if wparam & MK_LBUTTON != 0 => {
                push_win_event(
                    hwnd,
                    QueuedWinEvent::Input(InputEvent::Touch {
                        action: TouchAction::Move,
                        pointer_id: 0,
                        x: lo_i16(lparam),
                        y: hi_i16(lparam),
                        timestamp_ns: 0,
                    }),
                );
                0
            }
            WM_LBUTTONUP => {
                push_win_event(
                    hwnd,
                    QueuedWinEvent::Input(InputEvent::Touch {
                        action: TouchAction::Up,
                        pointer_id: 0,
                        x: lo_i16(lparam),
                        y: hi_i16(lparam),
                        timestamp_ns: 0,
                    }),
                );
                0
            }
            WM_KEYDOWN | WM_CHAR | WM_DEADCHAR => 0,
            WM_KEYUP => {
                push_win_event(
                    hwnd,
                    QueuedWinEvent::Input(InputEvent::Key {
                        action: KeyAction::Up,
                        key_code: wparam as u32,
                        unicode_char: 0,
                        repeat: false,
                        timestamp_ns: 0,
                    }),
                );
                0
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    type WndProc = unsafe extern "system" fn(Handle, u32, usize, isize) -> isize;

    #[repr(C)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    struct WndClassW {
        style: u32,
        lpfn_wnd_proc: Option<WndProc>,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: Handle,
        h_icon: Handle,
        h_cursor: Handle,
        h_br_background: Handle,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExW(lp_lib_file_name: *const u16, h_file: Handle, dw_flags: u32) -> Handle;
        fn FreeLibrary(h_lib_module: Handle) -> i32;
        fn GetProcAddress(h_module: Handle, lp_proc_name: *const c_char) -> Handle;
        fn GetModuleFileNameW(h_module: Handle, lp_filename: *mut u16, n_size: u32) -> u32;
        fn GetModuleHandleW(lp_module_name: *const u16) -> Handle;
        fn GetCurrentProcessId() -> u32;
        fn GetLastError() -> u32;
    }

    fn vk_to_ascii_char(vk: u32, shift: bool) -> Option<u32> {
        let ch = match vk {
            0x20 => b' ',
            0x30..=0x39 => {
                if shift {
                    b")!@#$%^&*("[(vk - 0x30) as usize]
                } else {
                    vk as u8
                }
            }
            0x41..=0x5A => {
                if shift {
                    vk as u8
                } else {
                    (vk as u8) + 32
                }
            }
            0x60..=0x69 if !shift => b'0' + (vk - 0x60) as u8,
            _ => return None,
        };
        Some(u32::from(ch))
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetKeyState(n_virt_key: i32) -> i16;
        fn MapVirtualKeyW(u_code: u32, u_map_type: u32) -> u32;
        fn DefWindowProcW(hwnd: Handle, msg: u32, wparam: usize, lparam: isize) -> isize;
        fn RegisterClassW(lp_wnd_class: *const WndClassW) -> u16;
        fn UnregisterClassW(lp_class_name: *const u16, h_instance: Handle) -> i32;
        fn CreateWindowExW(
            ex_style: u32,
            class_name: *const u16,
            window_name: *const u16,
            style: u32,
            x: i32,
            y: i32,
            width: i32,
            height: i32,
            parent: Handle,
            menu: Handle,
            instance: Handle,
            param: Handle,
        ) -> Handle;
        fn DestroyWindow(hwnd: Handle) -> i32;
        fn SetWindowPos(
            hwnd: Handle,
            insert_after: Handle,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> i32;
        fn IsWindowVisible(hwnd: Handle) -> i32;
        fn GetWindowLongW(hwnd: Handle, n_index: i32) -> i32;
        fn GetClientRect(hwnd: Handle, lp_rect: *mut Rect) -> i32;
        fn AdjustWindowRectEx(lp_rect: *mut Rect, style: u32, menu: i32, ex_style: u32) -> i32;
        fn PeekMessageW(
            lp_msg: *mut Msg,
            hwnd: Handle,
            msg_filter_min: u32,
            msg_filter_max: u32,
            remove_msg: u32,
        ) -> i32;
        fn TranslateMessage(lp_msg: *const Msg) -> i32;
        fn DispatchMessageW(lp_msg: *const Msg) -> isize;
        fn PostMessageW(hwnd: Handle, msg: u32, wparam: usize, lparam: isize) -> i32;
    }

    struct HiddenWindow {
        hwnd: Handle,
        instance: Handle,
        class_name: Vec<u16>,
        visible: bool,
        style: u32,
        ex_style: u32,
        close_requested: bool,
        pending_size: Option<(u32, u32)>,
        pending_high_surrogate: Option<u16>,
    }

    impl HiddenWindow {
        fn new_with_mode(
            title_str: &str,
            width: u32,
            height: u32,
            visible: bool,
        ) -> Result<Self, GlesError> {
            let instance = unsafe { GetModuleHandleW(ptr::null()) };
            if instance.is_null() {
                return Err(GlesError::AngleUnavailable(
                    "GetModuleHandleW returned null".to_owned(),
                ));
            }
            let pid = unsafe { GetCurrentProcessId() };
            let seq = HIDDEN_WND_SEQ.fetch_add(1, Ordering::Relaxed);
            let class_name = wide(OsStr::new(&format!("A64GlesHiddenWnd_{pid}_{seq}")));
            let title = wide(OsStr::new(title_str));
            let wc = WndClassW {
                style: 0,
                lpfn_wnd_proc: Some(a64_wnd_proc),
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: instance,
                h_icon: ptr::null_mut(),
                h_cursor: ptr::null_mut(),
                h_br_background: ptr::null_mut(),
                lpsz_menu_name: ptr::null(),
                lpsz_class_name: class_name.as_ptr(),
            };
            if unsafe { RegisterClassW(&wc) } == 0 {
                let err = unsafe { GetLastError() };
                return Err(GlesError::AngleUnavailable(format!(
                    "RegisterClassW failed: Win32 error {err}"
                )));
            }
            let (ex_style, style) = if visible {
                (0, (WS_OVERLAPPEDWINDOW & !WS_MAXIMIZEBOX) | WS_VISIBLE)
            } else {
                (WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, WS_POPUP)
            };
            let mut win_rect = Rect {
                left: 0,
                top: 0,
                right: width as i32,
                bottom: height as i32,
            };
            unsafe { AdjustWindowRectEx(&mut win_rect, style, 0, ex_style) };
            let outer_w = win_rect.right - win_rect.left;
            let outer_h = win_rect.bottom - win_rect.top;
            let hwnd = unsafe {
                CreateWindowExW(
                    ex_style,
                    class_name.as_ptr(),
                    title.as_ptr(),
                    style,
                    if visible { 64 } else { 0 },
                    if visible { 64 } else { 0 },
                    outer_w,
                    outer_h,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    instance,
                    ptr::null_mut(),
                )
            };
            if hwnd.is_null() {
                let err = unsafe { GetLastError() };
                unsafe { UnregisterClassW(class_name.as_ptr(), instance) };
                return Err(GlesError::AngleUnavailable(format!(
                    "CreateWindowExW failed: Win32 error {err}"
                )));
            }
            let win = Self {
                hwnd,
                instance,
                class_name,
                visible,
                style,
                ex_style,
                close_requested: false,
                pending_size: None,
                pending_high_surrogate: None,
            };
            if !visible && !win.is_hidden() {
                return Err(GlesError::AngleUnavailable(
                    "hidden HWND unexpectedly visible".to_owned(),
                ));
            }
            let (cw, ch) = win.client_size()?;
            if (cw, ch) != (width, height)
                && !(visible
                    && (1..=MAX_SURFACE_DIM).contains(&cw)
                    && (1..=MAX_SURFACE_DIM).contains(&ch))
            {
                return Err(GlesError::AngleUnavailable(format!(
                    "HWND client size {cw}x{ch} != requested {width}x{height}"
                )));
            }
            Ok(win)
        }

        fn is_hidden(&self) -> bool {
            unsafe { IsWindowVisible(self.hwnd) == 0 }
        }

        fn client_size(&self) -> Result<(u32, u32), GlesError> {
            let mut rect = Rect {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            if unsafe { GetClientRect(self.hwnd, &mut rect) } == 0 {
                let err = unsafe { GetLastError() };
                return Err(GlesError::AngleUnavailable(format!(
                    "GetClientRect failed: Win32 error {err}"
                )));
            }
            let w = (rect.right - rect.left).max(0) as u32;
            let h = (rect.bottom - rect.top).max(0) as u32;
            Ok((w, h))
        }

        fn resize(&self, width: u32, height: u32) -> Result<(), GlesError> {
            if let Ok((cw, ch)) = self.client_size()
                && (cw, ch) == (width, height)
            {
                return Ok(());
            }
            let mut win_rect = Rect {
                left: 0,
                top: 0,
                right: width as i32,
                bottom: height as i32,
            };
            unsafe { AdjustWindowRectEx(&mut win_rect, self.style, 0, self.ex_style) };
            let outer_w = win_rect.right - win_rect.left;
            let outer_h = win_rect.bottom - win_rect.top;
            if unsafe {
                SetWindowPos(
                    self.hwnd,
                    ptr::null_mut(),
                    0,
                    0,
                    outer_w,
                    outer_h,
                    SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
                )
            } == 0
            {
                let err = unsafe { GetLastError() };
                return Err(GlesError::AngleUnavailable(format!(
                    "SetWindowPos failed: Win32 error {err}"
                )));
            }
            if !self.visible && !self.is_hidden() {
                return Err(GlesError::AngleUnavailable(
                    "hidden HWND became visible after resize".to_owned(),
                ));
            }
            let (cw, ch) = self.client_size()?;
            if (cw, ch) != (width, height)
                && !(self.visible
                    && (1..=MAX_SURFACE_DIM).contains(&cw)
                    && (1..=MAX_SURFACE_DIM).contains(&ch))
            {
                return Err(GlesError::AngleUnavailable(format!(
                    "resized HWND client size {cw}x{ch} != requested {width}x{height}"
                )));
            }
            Ok(())
        }

        fn decode_wm_char_unit(&mut self, unit: u16) -> Option<u32> {
            if (0xD800..=0xDBFF).contains(&unit) {
                self.pending_high_surrogate = Some(unit);
                return None;
            }
            if (0xDC00..=0xDFFF).contains(&unit) {
                let hi = self.pending_high_surrogate.take()?;
                let cp = 0x1_0000 + (((u32::from(hi) - 0xD800) << 10) | (u32::from(unit) - 0xDC00));
                return char::from_u32(cp).map(|c| c as u32);
            }
            self.pending_high_surrogate = None;
            if unit >= 0x20 && unit != 0x7F {
                char::from_u32(u32::from(unit)).map(|c| c as u32)
            } else {
                Some(0)
            }
        }

        fn pump_events(&mut self, queue: &mut InputEventQueue) -> usize {
            let mut msg = Msg {
                hwnd: ptr::null_mut(),
                message: 0,
                wparam: 0,
                lparam: 0,
                time: 0,
                pt: Point { x: 0, y: 0 },
                l_private: 0,
            };
            let mut active_keydown_slot: Option<usize> = None;
            for _ in 0..256 {
                let got = unsafe { PeekMessageW(&mut msg, self.hwnd, 0, 0, PM_REMOVE) };
                if got == 0 {
                    break;
                }
                if msg.message == WM_KEYDOWN {
                    let vk = msg.wparam as u32;
                    let repeat = (msg.lparam & (1isize << 30)) != 0;
                    let _ = unsafe { TranslateMessage(&msg) };
                    unsafe { DispatchMessageW(&msg) };
                    let ctrl = (unsafe { GetKeyState(VK_CONTROL) } as u16 & 0x8000) != 0;
                    let alt = (unsafe { GetKeyState(VK_MENU) } as u16 & 0x8000) != 0;
                    let fallback_char = if ctrl || alt || vk == VK_PACKET {
                        0
                    } else {
                        let shift = (unsafe { GetKeyState(VK_SHIFT) } as u16 & 0x8000) != 0;
                        vk_to_ascii_char(vk, shift).unwrap_or_else(|| {
                            let mapped =
                                unsafe { MapVirtualKeyW(vk, MAPVK_VK_TO_CHAR) } & 0x7FFF_FFFF;
                            if (0x20..0x7F).contains(&mapped) {
                                if !shift && (b'A' as u32..=b'Z' as u32).contains(&mapped) {
                                    mapped + 32
                                } else {
                                    mapped
                                }
                            } else {
                                0
                            }
                        })
                    };
                    let mut q = WIN_EVENT_QUEUE
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if q.len() < 1024 {
                        let slot = q.len();
                        q.push_back((
                            self.hwnd as usize,
                            QueuedWinEvent::Input(InputEvent::Key {
                                action: KeyAction::Down,
                                key_code: vk,
                                unicode_char: fallback_char,
                                repeat,
                                timestamp_ns: 0,
                            }),
                        ));
                        active_keydown_slot = Some(slot);
                    }
                    continue;
                }
                if msg.message == WM_CHAR {
                    let repeat = (msg.lparam & (1isize << 30)) != 0;
                    if let Some(cp) = self.decode_wm_char_unit(msg.wparam as u16) {
                        if let Some(slot) = active_keydown_slot {
                            let mut q = WIN_EVENT_QUEUE
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if let Some((
                                id,
                                QueuedWinEvent::Input(InputEvent::Key {
                                    unicode_char: dst, ..
                                }),
                            )) = q.get_mut(slot)
                                && *id == self.hwnd as usize
                            {
                                *dst = cp;
                            }
                        } else if cp >= 0x20 {
                            push_win_event(
                                self.hwnd,
                                QueuedWinEvent::Input(InputEvent::Key {
                                    action: KeyAction::Down,
                                    key_code: 0,
                                    unicode_char: cp,
                                    repeat,
                                    timestamp_ns: 0,
                                }),
                            );
                        }
                    }
                    continue;
                }
                if msg.message == WM_DEADCHAR {
                    if let Some(slot) = active_keydown_slot {
                        let mut q = WIN_EVENT_QUEUE
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if let Some((
                            id,
                            QueuedWinEvent::Input(InputEvent::Key {
                                unicode_char: dst, ..
                            }),
                        )) = q.get_mut(slot)
                            && *id == self.hwnd as usize
                        {
                            *dst = 0;
                        }
                    }
                    continue;
                }
                unsafe {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            let mut count = 0usize;
            let my_id = self.hwnd as usize;
            let mut drained = WIN_EVENT_QUEUE
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut keep = VecDeque::new();
            while let Some((id, ev)) = drained.pop_front() {
                if id != my_id {
                    keep.push_back((id, ev));
                    continue;
                }
                count += 1;
                match ev {
                    QueuedWinEvent::Close => self.close_requested = true,
                    QueuedWinEvent::Resize(w, h) => self.pending_size = Some((w, h)),
                    QueuedWinEvent::Input(inp) => {
                        let _ = queue.push(inp);
                    }
                }
            }
            *drained = keep;
            count
        }
    }

    #[test]
    fn wm_char_combines_surrogates_once_and_discards_unpaired_units() {
        // No window or class was created, so skip the Win32 cleanup in Drop.
        let mut window = std::mem::ManuallyDrop::new(HiddenWindow {
            hwnd: ptr::null_mut(),
            instance: ptr::null_mut(),
            class_name: Vec::new(),
            visible: false,
            style: 0,
            ex_style: 0,
            close_requested: false,
            pending_size: None,
            pending_high_surrogate: None,
        });
        let mut decode = |unit| window.decode_wm_char_unit(unit);
        assert_eq!(decode(0xD83D), None);
        assert_eq!(decode(0xDE00), Some(0x1F600));
        assert_eq!(decode(0xDE00), None);
        assert_eq!(decode(0xD83D), None);
        assert_eq!(decode(0x0041), Some('A' as u32));
        assert_eq!(decode(0xDE00), None);
    }

    impl Drop for HiddenWindow {
        fn drop(&mut self) {
            let my_id = self.hwnd as usize;
            let mut drained = WIN_EVENT_QUEUE
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            drained.retain(|(id, _)| *id != my_id);
            drop(drained);
            unsafe {
                if !self.hwnd.is_null() {
                    DestroyWindow(self.hwnd);
                }
                UnregisterClassW(self.class_name.as_ptr(), self.instance);
            }
        }
    }

    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn load_dll(path: &Path) -> Result<Handle, GlesError> {
        let canonical = std::fs::canonicalize(path).map_err(|e| {
            GlesError::AngleUnavailable(format!("cannot canonicalize {}: {e}", path.display()))
        })?;
        // Strip Windows extended-length prefix `\\?\` when comparing/loading.
        let clean = canonical
            .to_string_lossy()
            .strip_prefix(r"\\?\")
            .map(std::path::PathBuf::from)
            .unwrap_or(canonical);
        if !clean.is_file() {
            return Err(GlesError::AngleUnavailable(format!(
                "missing ANGLE DLL: {}",
                clean.display()
            )));
        }
        let w = wide(clean.as_os_str());
        // SAFETY: `w` is NUL-terminated UTF-16; flags restrict resolution strictly to DLL dir + System32.
        let handle = unsafe {
            LoadLibraryExW(
                w.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if handle.is_null() {
            let err = unsafe { GetLastError() };
            return Err(GlesError::AngleUnavailable(format!(
                "LoadLibraryExW({}) failed: Win32 error {err}",
                clean.display()
            )));
        }
        let mut buf = vec![0u16; 32768];
        let n = unsafe { GetModuleFileNameW(handle, buf.as_mut_ptr(), buf.len() as u32) };
        if n == 0 || n as usize >= buf.len() {
            unsafe { FreeLibrary(handle) };
            return Err(GlesError::AngleUnavailable(
                "GetModuleFileNameW failed for loaded ANGLE DLL".to_owned(),
            ));
        }
        let loaded = String::from_utf16_lossy(&buf[..n as usize]);
        if !loaded.eq_ignore_ascii_case(&clean.to_string_lossy()) {
            unsafe { FreeLibrary(handle) };
            return Err(GlesError::AngleUnavailable(format!(
                "loaded DLL path mismatch: expected {}, got {loaded}",
                clean.display()
            )));
        }
        Ok(handle)
    }

    unsafe fn sym<T: Copy>(lib: Handle, name: &[u8]) -> Result<T, GlesError> {
        debug_assert!(name.last() == Some(&0));
        // SAFETY: caller guarantees `lib` is valid and `name` is NUL-terminated ASCII, and `T` matches exact ABI signature.
        let p = unsafe { GetProcAddress(lib, name.as_ptr().cast()) };
        if p.is_null() {
            let label = String::from_utf8_lossy(&name[..name.len().saturating_sub(1)]);
            return Err(GlesError::AngleUnavailable(format!(
                "missing ANGLE symbol {label}"
            )));
        }
        Ok(unsafe { std::mem::transmute_copy(&p) })
    }

    #[derive(Clone, Copy)]
    struct EglFns {
        get_proc_address: unsafe extern "system" fn(*const c_char) -> Handle,
        get_error: unsafe extern "system" fn() -> i32,
        initialize: unsafe extern "system" fn(Handle, *mut i32, *mut i32) -> u32,
        terminate: unsafe extern "system" fn(Handle) -> u32,
        bind_api: unsafe extern "system" fn(u32) -> u32,
        choose_config:
            unsafe extern "system" fn(Handle, *const i32, *mut Handle, i32, *mut i32) -> u32,
        get_config_attrib: unsafe extern "system" fn(Handle, Handle, i32, *mut i32) -> u32,
        create_pbuffer_surface: unsafe extern "system" fn(Handle, Handle, *const i32) -> Handle,
        create_window_surface:
            unsafe extern "system" fn(Handle, Handle, Handle, *const i32) -> Handle,
        query_surface: unsafe extern "system" fn(Handle, Handle, i32, *mut i32) -> u32,
        swap_buffers: unsafe extern "system" fn(Handle, Handle) -> u32,
        swap_interval: unsafe extern "system" fn(Handle, i32) -> u32,
        destroy_surface: unsafe extern "system" fn(Handle, Handle) -> u32,
        create_context: unsafe extern "system" fn(Handle, Handle, Handle, *const i32) -> Handle,
        destroy_context: unsafe extern "system" fn(Handle, Handle) -> u32,
        make_current: unsafe extern "system" fn(Handle, Handle, Handle, Handle) -> u32,
        get_current_context: unsafe extern "system" fn() -> Handle,
        get_current_surface: unsafe extern "system" fn(i32) -> Handle,
        release_thread: unsafe extern "system" fn() -> u32,
    }

    #[derive(Clone, Copy)]
    struct GlFns {
        get_string: unsafe extern "system" fn(u32) -> *const c_char,
        get_integerv: unsafe extern "system" fn(u32, *mut i32),
        get_error: unsafe extern "system" fn() -> u32,
        create_shader: unsafe extern "system" fn(u32) -> u32,
        shader_source: unsafe extern "system" fn(u32, i32, *const *const c_char, *const i32),
        compile_shader: unsafe extern "system" fn(u32),
        get_shaderiv: unsafe extern "system" fn(u32, u32, *mut i32),
        get_shader_info_log: unsafe extern "system" fn(u32, i32, *mut i32, *mut c_char),
        delete_shader: unsafe extern "system" fn(u32),
        create_program: unsafe extern "system" fn() -> u32,
        attach_shader: unsafe extern "system" fn(u32, u32),
        link_program: unsafe extern "system" fn(u32),
        get_programiv: unsafe extern "system" fn(u32, u32, *mut i32),
        get_program_info_log: unsafe extern "system" fn(u32, i32, *mut i32, *mut c_char),
        use_program: unsafe extern "system" fn(u32),
        delete_program: unsafe extern "system" fn(u32),
        get_uniform_location: unsafe extern "system" fn(u32, *const c_char) -> i32,
        uniform_1i: unsafe extern "system" fn(i32, i32),
        uniform_1ui: unsafe extern "system" fn(i32, u32),
        uniform_1f: unsafe extern "system" fn(i32, f32),
        uniform_2f: unsafe extern "system" fn(i32, f32, f32),
        uniform_3f: unsafe extern "system" fn(i32, f32, f32, f32),
        uniform_4f: unsafe extern "system" fn(i32, f32, f32, f32, f32),
        uniform_1iv: unsafe extern "system" fn(i32, i32, *const i32),
        uniform_2fv: unsafe extern "system" fn(i32, i32, *const f32),
        uniform_4iv: unsafe extern "system" fn(i32, i32, *const i32),
        uniform_matrix2fv: unsafe extern "system" fn(i32, i32, u8, *const f32),
        uniform_matrix3fv: unsafe extern "system" fn(i32, i32, u8, *const f32),
        uniform_matrix4fv: unsafe extern "system" fn(i32, i32, u8, *const f32),
        gen_vertex_arrays: unsafe extern "system" fn(i32, *mut u32),
        bind_vertex_array: unsafe extern "system" fn(u32),
        delete_vertex_arrays: unsafe extern "system" fn(i32, *const u32),
        gen_buffers: unsafe extern "system" fn(i32, *mut u32),
        bind_buffer: unsafe extern "system" fn(u32, u32),
        bind_buffer_base: unsafe extern "system" fn(u32, u32, u32),
        bind_buffer_range: unsafe extern "system" fn(u32, u32, u32, isize, isize),
        copy_buffer_sub_data: unsafe extern "system" fn(u32, u32, isize, isize, isize),
        map_buffer_range: unsafe extern "system" fn(u32, isize, isize, u32) -> *mut c_void,
        unmap_buffer: unsafe extern "system" fn(u32) -> u8,
        get_uniform_block_index: unsafe extern "system" fn(u32, *const c_char) -> u32,
        uniform_block_binding: unsafe extern "system" fn(u32, u32, u32),
        draw_buffers: unsafe extern "system" fn(i32, *const u32),
        clear_buffer_fv: unsafe extern "system" fn(u32, i32, *const f32),
        buffer_data: unsafe extern "system" fn(u32, isize, *const c_void, u32),
        buffer_sub_data: unsafe extern "system" fn(u32, isize, isize, *const c_void),
        delete_buffers: unsafe extern "system" fn(i32, *const u32),
        vertex_attrib_pointer: unsafe extern "system" fn(u32, i32, u32, u8, i32, *const c_void),
        vertex_attrib_i_pointer: unsafe extern "system" fn(u32, i32, u32, i32, *const c_void),
        enable_vertex_attrib_array: unsafe extern "system" fn(u32),
        disable_vertex_attrib_array: unsafe extern "system" fn(u32),
        vertex_attrib_divisor: unsafe extern "system" fn(u32, u32),
        gen_textures: unsafe extern "system" fn(i32, *mut u32),
        bind_texture: unsafe extern "system" fn(u32, u32),
        active_texture: unsafe extern "system" fn(u32),
        tex_image_2d:
            unsafe extern "system" fn(u32, i32, i32, i32, i32, i32, u32, u32, *const c_void),
        tex_storage_2d: unsafe extern "system" fn(u32, i32, u32, i32, i32),
        tex_sub_image_2d:
            unsafe extern "system" fn(u32, i32, i32, i32, i32, i32, u32, u32, *const c_void),
        tex_parameteri: unsafe extern "system" fn(u32, u32, i32),
        generate_mipmap: unsafe extern "system" fn(u32),
        delete_textures: unsafe extern "system" fn(i32, *const u32),
        viewport: unsafe extern "system" fn(i32, i32, i32, i32),
        scissor: unsafe extern "system" fn(i32, i32, i32, i32),
        enable: unsafe extern "system" fn(u32),
        disable: unsafe extern "system" fn(u32),
        blend_func: unsafe extern "system" fn(u32, u32),
        blend_func_separate: unsafe extern "system" fn(u32, u32, u32, u32),
        cull_face: unsafe extern "system" fn(u32),
        front_face: unsafe extern "system" fn(u32),
        depth_func: unsafe extern "system" fn(u32),
        depth_mask: unsafe extern "system" fn(u8),
        depth_rangef: unsafe extern "system" fn(f32, f32),
        polygon_offset: unsafe extern "system" fn(f32, f32),
        stencil_func: unsafe extern "system" fn(u32, i32, u32),
        stencil_op: unsafe extern "system" fn(u32, u32, u32),
        stencil_mask: unsafe extern "system" fn(u32),
        clear_stencil: unsafe extern "system" fn(i32),
        color_mask: unsafe extern "system" fn(u8, u8, u8, u8),
        clear_color: unsafe extern "system" fn(f32, f32, f32, f32),
        clear_depthf: unsafe extern "system" fn(f32),
        clear: unsafe extern "system" fn(u32),
        draw_arrays: unsafe extern "system" fn(u32, i32, i32),
        draw_elements: unsafe extern "system" fn(u32, i32, u32, *const c_void),
        draw_arrays_instanced: unsafe extern "system" fn(u32, i32, i32, i32),
        draw_elements_instanced: unsafe extern "system" fn(u32, i32, u32, *const c_void, i32),
        pixel_storei: unsafe extern "system" fn(u32, i32),
        read_pixels: unsafe extern "system" fn(i32, i32, i32, i32, u32, u32, *mut c_void),
        finish: unsafe extern "system" fn(),
        gen_framebuffers: unsafe extern "system" fn(i32, *mut u32),
        bind_framebuffer: unsafe extern "system" fn(u32, u32),
        delete_framebuffers: unsafe extern "system" fn(i32, *const u32),
        framebuffer_texture_2d: unsafe extern "system" fn(u32, u32, u32, u32, i32),
        check_framebuffer_status: unsafe extern "system" fn(u32) -> u32,
        blit_framebuffer:
            unsafe extern "system" fn(i32, i32, i32, i32, i32, i32, i32, i32, u32, u32),
        gen_renderbuffers: unsafe extern "system" fn(i32, *mut u32),
        bind_renderbuffer: unsafe extern "system" fn(u32, u32),
        delete_renderbuffers: unsafe extern "system" fn(i32, *const u32),
        renderbuffer_storage: unsafe extern "system" fn(u32, u32, i32, i32),
        framebuffer_renderbuffer: unsafe extern "system" fn(u32, u32, u32, u32),
        fence_sync: unsafe extern "system" fn(u32, u32) -> Handle,
        client_wait_sync: unsafe extern "system" fn(Handle, u32, u64) -> u32,
        delete_sync: unsafe extern "system" fn(Handle),
        gen_samplers: unsafe extern "system" fn(i32, *mut u32),
        delete_samplers: unsafe extern "system" fn(i32, *const u32),
        bind_sampler: unsafe extern "system" fn(u32, u32),
        sampler_parameteri: unsafe extern "system" fn(u32, u32, i32),
        tex_parameterf: unsafe extern "system" fn(u32, u32, f32),
        get_stringi: unsafe extern "system" fn(u32, u32) -> *const c_char,
        read_buffer: unsafe extern "system" fn(u32),
        bind_attrib_location: unsafe extern "system" fn(u32, u32, *const c_char),
        compressed_tex_image_2d:
            unsafe extern "system" fn(u32, i32, u32, i32, i32, i32, i32, *const c_void),
        compressed_tex_sub_image_2d:
            unsafe extern "system" fn(u32, i32, i32, i32, i32, i32, u32, i32, *const c_void),
        copy_tex_sub_image_2d: unsafe extern "system" fn(u32, i32, i32, i32, i32, i32, i32, i32),
        get_active_uniform:
            unsafe extern "system" fn(u32, u32, i32, *mut i32, *mut i32, *mut u32, *mut c_char),
        release_shader_compiler: unsafe extern "system" fn(),
        tex_parameterfv: unsafe extern "system" fn(u32, u32, *const f32),
    }

    /// Optional runtime-loaded host ANGLE (D3D11) EGL 1.5 / GLES 3.0 backend.
    ///
    /// Safety note: Krita's ANGLE 2.1.0 D3D11 build (`f2280c0c5f93+krita_qt5`)
    /// exhibits cross-thread state corruption and access violations when multiple
    /// live `EGLContext`s exist across threads. Only one active `AngleBackend`
    /// instance is permitted per process at a time; concurrent attempts return
    /// `Err(GlesError::AngleUnavailable(_))`.
    pub struct AngleBackend {
        egl_lib: Handle,
        gl_lib: Handle,
        egl: EglFns,
        gl: GlFns,
        display: Handle,
        config: Handle,
        context: Handle,
        surface: Handle,
        hidden_window: Option<HiddenWindow>,
        is_window_surface: bool,
        vao: u32,
        info: AngleProbeInfo,
        shader_map: BTreeMap<u32, u32>,
        program_map: BTreeMap<u32, u32>,
        buffer_map: BTreeMap<u32, u32>,
        texture_map: BTreeMap<u32, u32>,
        framebuffer_map: BTreeMap<u32, u32>,
        renderbuffer_map: BTreeMap<u32, u32>,
        sync_map: BTreeMap<u32, Handle>,
        sampler_map: BTreeMap<u32, u32>,
    }

    impl AngleBackend {
        pub fn load_default() -> Result<Self, GlesError> {
            let dir = discover_angle_dir().ok_or_else(|| {
                GlesError::AngleUnavailable(
                    "no ANGLE DLL directory found (set A64_ANGLE_DIR or install ANGLE)".to_owned(),
                )
            })?;
            Self::load_from_dir(&dir)
        }

        pub fn load_from_dir(dir: &Path) -> Result<Self, GlesError> {
            let egl_path = dir.join("libEGL.dll");
            let gl_path = dir.join("libGLESv2.dll");
            if !egl_path.is_file() || !gl_path.is_file() {
                return Err(GlesError::AngleUnavailable(format!(
                    "libEGL.dll or libGLESv2.dll not found in {}",
                    dir.display()
                )));
            }
            let egl_lib = load_dll(&egl_path)?;
            let gl_lib = match load_dll(&gl_path) {
                Ok(h) => h,
                Err(e) => {
                    unsafe { FreeLibrary(egl_lib) };
                    return Err(e);
                }
            };

            let init_res = (|| -> Result<Self, GlesError> {
                // SAFETY: all symbols are verified against Khronos EGL 1.5 / GLES 3.0 signatures.
                let egl = unsafe {
                    EglFns {
                        get_proc_address: sym(egl_lib, b"eglGetProcAddress\0")?,
                        get_error: sym(egl_lib, b"eglGetError\0")?,
                        initialize: sym(egl_lib, b"eglInitialize\0")?,
                        terminate: sym(egl_lib, b"eglTerminate\0")?,
                        bind_api: sym(egl_lib, b"eglBindAPI\0")?,
                        choose_config: sym(egl_lib, b"eglChooseConfig\0")?,
                        get_config_attrib: sym(egl_lib, b"eglGetConfigAttrib\0")?,
                        create_pbuffer_surface: sym(egl_lib, b"eglCreatePbufferSurface\0")?,
                        create_window_surface: sym(egl_lib, b"eglCreateWindowSurface\0")?,
                        query_surface: sym(egl_lib, b"eglQuerySurface\0")?,
                        swap_buffers: sym(egl_lib, b"eglSwapBuffers\0")?,
                        swap_interval: sym(egl_lib, b"eglSwapInterval\0")?,
                        destroy_surface: sym(egl_lib, b"eglDestroySurface\0")?,
                        create_context: sym(egl_lib, b"eglCreateContext\0")?,
                        destroy_context: sym(egl_lib, b"eglDestroyContext\0")?,
                        make_current: sym(egl_lib, b"eglMakeCurrent\0")?,
                        get_current_context: sym(egl_lib, b"eglGetCurrentContext\0")?,
                        get_current_surface: sym(egl_lib, b"eglGetCurrentSurface\0")?,
                        release_thread: sym(egl_lib, b"eglReleaseThread\0")?,
                    }
                };
                let gl = unsafe {
                    GlFns {
                        get_string: sym(gl_lib, b"glGetString\0")?,
                        get_integerv: sym(gl_lib, b"glGetIntegerv\0")?,
                        get_error: sym(gl_lib, b"glGetError\0")?,
                        create_shader: sym(gl_lib, b"glCreateShader\0")?,
                        shader_source: sym(gl_lib, b"glShaderSource\0")?,
                        compile_shader: sym(gl_lib, b"glCompileShader\0")?,
                        get_shaderiv: sym(gl_lib, b"glGetShaderiv\0")?,
                        get_shader_info_log: sym(gl_lib, b"glGetShaderInfoLog\0")?,
                        delete_shader: sym(gl_lib, b"glDeleteShader\0")?,
                        create_program: sym(gl_lib, b"glCreateProgram\0")?,
                        attach_shader: sym(gl_lib, b"glAttachShader\0")?,
                        link_program: sym(gl_lib, b"glLinkProgram\0")?,
                        get_programiv: sym(gl_lib, b"glGetProgramiv\0")?,
                        get_program_info_log: sym(gl_lib, b"glGetProgramInfoLog\0")?,
                        use_program: sym(gl_lib, b"glUseProgram\0")?,
                        delete_program: sym(gl_lib, b"glDeleteProgram\0")?,
                        get_uniform_location: sym(gl_lib, b"glGetUniformLocation\0")?,
                        uniform_1i: sym(gl_lib, b"glUniform1i\0")?,
                        uniform_1ui: sym(gl_lib, b"glUniform1ui\0")?,
                        uniform_1f: sym(gl_lib, b"glUniform1f\0")?,
                        uniform_2f: sym(gl_lib, b"glUniform2f\0")?,
                        uniform_3f: sym(gl_lib, b"glUniform3f\0")?,
                        uniform_4f: sym(gl_lib, b"glUniform4f\0")?,
                        uniform_1iv: sym(gl_lib, b"glUniform1iv\0")?,
                        uniform_2fv: sym(gl_lib, b"glUniform2fv\0")?,
                        uniform_4iv: sym(gl_lib, b"glUniform4iv\0")?,
                        uniform_matrix2fv: sym(gl_lib, b"glUniformMatrix2fv\0")?,
                        uniform_matrix3fv: sym(gl_lib, b"glUniformMatrix3fv\0")?,
                        uniform_matrix4fv: sym(gl_lib, b"glUniformMatrix4fv\0")?,
                        gen_vertex_arrays: sym(gl_lib, b"glGenVertexArrays\0")?,
                        bind_vertex_array: sym(gl_lib, b"glBindVertexArray\0")?,
                        delete_vertex_arrays: sym(gl_lib, b"glDeleteVertexArrays\0")?,
                        gen_buffers: sym(gl_lib, b"glGenBuffers\0")?,
                        bind_buffer: sym(gl_lib, b"glBindBuffer\0")?,
                        bind_buffer_base: sym(gl_lib, b"glBindBufferBase\0")?,
                        bind_buffer_range: sym(gl_lib, b"glBindBufferRange\0")?,
                        copy_buffer_sub_data: sym(gl_lib, b"glCopyBufferSubData\0")?,
                        map_buffer_range: sym(gl_lib, b"glMapBufferRange\0")?,
                        unmap_buffer: sym(gl_lib, b"glUnmapBuffer\0")?,
                        get_uniform_block_index: sym(gl_lib, b"glGetUniformBlockIndex\0")?,
                        uniform_block_binding: sym(gl_lib, b"glUniformBlockBinding\0")?,
                        draw_buffers: sym(gl_lib, b"glDrawBuffers\0")?,
                        clear_buffer_fv: sym(gl_lib, b"glClearBufferfv\0")?,
                        buffer_data: sym(gl_lib, b"glBufferData\0")?,
                        buffer_sub_data: sym(gl_lib, b"glBufferSubData\0")?,
                        delete_buffers: sym(gl_lib, b"glDeleteBuffers\0")?,
                        vertex_attrib_pointer: sym(gl_lib, b"glVertexAttribPointer\0")?,
                        vertex_attrib_i_pointer: sym(gl_lib, b"glVertexAttribIPointer\0")?,
                        enable_vertex_attrib_array: sym(gl_lib, b"glEnableVertexAttribArray\0")?,
                        disable_vertex_attrib_array: sym(gl_lib, b"glDisableVertexAttribArray\0")?,
                        vertex_attrib_divisor: sym(gl_lib, b"glVertexAttribDivisor\0")?,
                        gen_textures: sym(gl_lib, b"glGenTextures\0")?,
                        bind_texture: sym(gl_lib, b"glBindTexture\0")?,
                        active_texture: sym(gl_lib, b"glActiveTexture\0")?,
                        tex_image_2d: sym(gl_lib, b"glTexImage2D\0")?,
                        tex_storage_2d: sym(gl_lib, b"glTexStorage2D\0")?,
                        tex_sub_image_2d: sym(gl_lib, b"glTexSubImage2D\0")?,
                        tex_parameteri: sym(gl_lib, b"glTexParameteri\0")?,
                        generate_mipmap: sym(gl_lib, b"glGenerateMipmap\0")?,
                        delete_textures: sym(gl_lib, b"glDeleteTextures\0")?,
                        viewport: sym(gl_lib, b"glViewport\0")?,
                        scissor: sym(gl_lib, b"glScissor\0")?,
                        enable: sym(gl_lib, b"glEnable\0")?,
                        disable: sym(gl_lib, b"glDisable\0")?,
                        blend_func: sym(gl_lib, b"glBlendFunc\0")?,
                        blend_func_separate: sym(gl_lib, b"glBlendFuncSeparate\0")?,
                        cull_face: sym(gl_lib, b"glCullFace\0")?,
                        front_face: sym(gl_lib, b"glFrontFace\0")?,
                        depth_func: sym(gl_lib, b"glDepthFunc\0")?,
                        depth_mask: sym(gl_lib, b"glDepthMask\0")?,
                        depth_rangef: sym(gl_lib, b"glDepthRangef\0")?,
                        polygon_offset: sym(gl_lib, b"glPolygonOffset\0")?,
                        stencil_func: sym(gl_lib, b"glStencilFunc\0")?,
                        stencil_op: sym(gl_lib, b"glStencilOp\0")?,
                        stencil_mask: sym(gl_lib, b"glStencilMask\0")?,
                        clear_stencil: sym(gl_lib, b"glClearStencil\0")?,
                        color_mask: sym(gl_lib, b"glColorMask\0")?,
                        clear_color: sym(gl_lib, b"glClearColor\0")?,
                        clear_depthf: sym(gl_lib, b"glClearDepthf\0")?,
                        clear: sym(gl_lib, b"glClear\0")?,
                        draw_arrays: sym(gl_lib, b"glDrawArrays\0")?,
                        draw_elements: sym(gl_lib, b"glDrawElements\0")?,
                        draw_arrays_instanced: sym(gl_lib, b"glDrawArraysInstanced\0")?,
                        draw_elements_instanced: sym(gl_lib, b"glDrawElementsInstanced\0")?,
                        pixel_storei: sym(gl_lib, b"glPixelStorei\0")?,
                        read_pixels: sym(gl_lib, b"glReadPixels\0")?,
                        finish: sym(gl_lib, b"glFinish\0")?,
                        gen_framebuffers: sym(gl_lib, b"glGenFramebuffers\0")?,
                        bind_framebuffer: sym(gl_lib, b"glBindFramebuffer\0")?,
                        delete_framebuffers: sym(gl_lib, b"glDeleteFramebuffers\0")?,
                        framebuffer_texture_2d: sym(gl_lib, b"glFramebufferTexture2D\0")?,
                        check_framebuffer_status: sym(gl_lib, b"glCheckFramebufferStatus\0")?,
                        blit_framebuffer: sym(gl_lib, b"glBlitFramebuffer\0")?,
                        gen_renderbuffers: sym(gl_lib, b"glGenRenderbuffers\0")?,
                        bind_renderbuffer: sym(gl_lib, b"glBindRenderbuffer\0")?,
                        delete_renderbuffers: sym(gl_lib, b"glDeleteRenderbuffers\0")?,
                        renderbuffer_storage: sym(gl_lib, b"glRenderbufferStorage\0")?,
                        framebuffer_renderbuffer: sym(gl_lib, b"glFramebufferRenderbuffer\0")?,
                        fence_sync: sym(gl_lib, b"glFenceSync\0")?,
                        client_wait_sync: sym(gl_lib, b"glClientWaitSync\0")?,
                        delete_sync: sym(gl_lib, b"glDeleteSync\0")?,
                        gen_samplers: sym(gl_lib, b"glGenSamplers\0")?,
                        delete_samplers: sym(gl_lib, b"glDeleteSamplers\0")?,
                        bind_sampler: sym(gl_lib, b"glBindSampler\0")?,
                        sampler_parameteri: sym(gl_lib, b"glSamplerParameteri\0")?,
                        tex_parameterf: sym(gl_lib, b"glTexParameterf\0")?,
                        get_stringi: sym(gl_lib, b"glGetStringi\0")?,
                        read_buffer: sym(gl_lib, b"glReadBuffer\0")?,
                        bind_attrib_location: sym(gl_lib, b"glBindAttribLocation\0")?,
                        compressed_tex_image_2d: sym(gl_lib, b"glCompressedTexImage2D\0")?,
                        compressed_tex_sub_image_2d: sym(gl_lib, b"glCompressedTexSubImage2D\0")?,
                        copy_tex_sub_image_2d: sym(gl_lib, b"glCopyTexSubImage2D\0")?,
                        get_active_uniform: sym(gl_lib, b"glGetActiveUniform\0")?,
                        release_shader_compiler: sym(gl_lib, b"glReleaseShaderCompiler\0")?,
                        tex_parameterfv: sym(gl_lib, b"glTexParameterfv\0")?,
                    }
                };

                let get_plat_raw = unsafe {
                    (egl.get_proc_address)(b"eglGetPlatformDisplayEXT\0".as_ptr().cast())
                };
                if get_plat_raw.is_null() {
                    return Err(GlesError::AngleUnavailable(
                        "eglGetPlatformDisplayEXT unavailable".to_owned(),
                    ));
                }
                let get_plat: unsafe extern "system" fn(u32, Handle, *const i32) -> Handle =
                    unsafe { std::mem::transmute_copy(&get_plat_raw) };

                let disp_attrs = [
                    EGL_PLATFORM_ANGLE_TYPE_ANGLE,
                    EGL_PLATFORM_ANGLE_TYPE_D3D11_ANGLE,
                    EGL_PLATFORM_ANGLE_DEVICE_TYPE_ANGLE,
                    EGL_PLATFORM_ANGLE_DEVICE_TYPE_HARDWARE_ANGLE,
                    EGL_NONE,
                ];
                let mut active = lock_display_refcount();
                if *active > 0 {
                    return Err(GlesError::AngleUnavailable(
                        "another host ANGLE backend instance is already active (single-instance ownership required for ANGLE D3D11 safety)"
                            .to_owned(),
                    ));
                }
                let (mut egl_major, mut egl_minor) = (0i32, 0i32);
                let display = unsafe {
                    get_plat(
                        EGL_PLATFORM_ANGLE_ANGLE,
                        ptr::null_mut(),
                        disp_attrs.as_ptr(),
                    )
                };
                if display.is_null() {
                    let code = unsafe { (egl.get_error)() };
                    return Err(GlesError::AngleError {
                        operation: "eglGetPlatformDisplayEXT",
                        code,
                    });
                }
                if unsafe { (egl.initialize)(display, &mut egl_major, &mut egl_minor) } == 0 {
                    let code = unsafe { (egl.get_error)() };
                    if *active == 0 {
                        unsafe { (egl.terminate)(display) };
                    }
                    return Err(GlesError::AngleError {
                        operation: "eglInitialize",
                        code,
                    });
                }
                *active = active.saturating_add(1);
                let terminate_if_unused = |active: &mut usize| {
                    *active = active.saturating_sub(1);
                    if *active == 0 {
                        unsafe { (egl.terminate)(display) };
                    }
                };

                if unsafe { (egl.bind_api)(EGL_OPENGL_ES_API) } == 0 {
                    let code = unsafe { (egl.get_error)() };
                    terminate_if_unused(&mut active);
                    return Err(GlesError::AngleError {
                        operation: "eglBindAPI",
                        code,
                    });
                }

                let cfg_attrs = [
                    EGL_SURFACE_TYPE,
                    EGL_PBUFFER_BIT | EGL_WINDOW_BIT,
                    EGL_RENDERABLE_TYPE,
                    EGL_OPENGL_ES3_BIT,
                    EGL_RED_SIZE,
                    8,
                    EGL_GREEN_SIZE,
                    8,
                    EGL_BLUE_SIZE,
                    8,
                    EGL_ALPHA_SIZE,
                    8,
                    EGL_DEPTH_SIZE,
                    24,
                    EGL_STENCIL_SIZE,
                    8,
                    EGL_SAMPLE_BUFFERS,
                    0,
                    EGL_SAMPLES,
                    0,
                    EGL_NONE,
                ];
                let mut config: Handle = ptr::null_mut();
                let mut num_cfg = 0i32;
                if unsafe {
                    (egl.choose_config)(display, cfg_attrs.as_ptr(), &mut config, 1, &mut num_cfg)
                } == 0
                    || num_cfg < 1
                    || config.is_null()
                {
                    let code = unsafe { (egl.get_error)() };
                    terminate_if_unused(&mut active);
                    return Err(GlesError::AngleError {
                        operation: "eglChooseConfig",
                        code,
                    });
                }

                let ctx_attrs = [EGL_CONTEXT_CLIENT_VERSION, 3, EGL_NONE];
                let context = unsafe {
                    (egl.create_context)(display, config, ptr::null_mut(), ctx_attrs.as_ptr())
                };
                if context.is_null() {
                    let code = unsafe { (egl.get_error)() };
                    terminate_if_unused(&mut active);
                    return Err(GlesError::AngleError {
                        operation: "eglCreateContext",
                        code,
                    });
                }

                let pbuf_attrs = [EGL_WIDTH, 1, EGL_HEIGHT, 1, EGL_NONE];
                let surface =
                    unsafe { (egl.create_pbuffer_surface)(display, config, pbuf_attrs.as_ptr()) };
                if surface.is_null() {
                    let code = unsafe { (egl.get_error)() };
                    unsafe { (egl.destroy_context)(display, context) };
                    terminate_if_unused(&mut active);
                    return Err(GlesError::AngleError {
                        operation: "eglCreatePbufferSurface",
                        code,
                    });
                }

                if unsafe { (egl.make_current)(display, surface, surface, context) } == 0 {
                    let code = unsafe { (egl.get_error)() };
                    unsafe {
                        (egl.destroy_surface)(display, surface);
                        (egl.destroy_context)(display, context);
                    }
                    terminate_if_unused(&mut active);
                    return Err(GlesError::AngleError {
                        operation: "eglMakeCurrent",
                        code,
                    });
                }

                let (mut gl_major, mut gl_minor) = (0i32, 0i32);
                unsafe {
                    (gl.get_integerv)(GL_MAJOR_VERSION, &mut gl_major);
                    (gl.get_integerv)(GL_MINOR_VERSION, &mut gl_minor);
                }
                if gl_major < 3 {
                    unsafe {
                        (egl.make_current)(
                            display,
                            ptr::null_mut(),
                            ptr::null_mut(),
                            ptr::null_mut(),
                        );
                        (egl.destroy_surface)(display, surface);
                        (egl.destroy_context)(display, context);
                    }
                    terminate_if_unused(&mut active);
                    return Err(GlesError::AngleUnavailable(format!(
                        "ANGLE context GLES {gl_major}.{gl_minor} is below 3.0"
                    )));
                }

                let gl_str = |token: u32| -> String {
                    let p = unsafe { (gl.get_string)(token) };
                    if p.is_null() {
                        String::new()
                    } else {
                        unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
                    }
                };

                let mut vao = 0u32;
                unsafe {
                    (gl.gen_vertex_arrays)(1, &mut vao);
                    (gl.bind_vertex_array)(vao);
                    (gl.disable)(GL_DITHER);
                    (gl.pixel_storei)(GL_PACK_ALIGNMENT, 1);
                    (gl.pixel_storei)(GL_UNPACK_ALIGNMENT, 1);
                }

                let info = AngleProbeInfo {
                    dll_dir: dir.to_string_lossy().into_owned(),
                    egl_version: (egl_major, egl_minor),
                    gles_version: (gl_major, gl_minor),
                    gl_version: gl_str(GL_VERSION),
                    gl_vendor: gl_str(GL_VENDOR),
                    gl_renderer: gl_str(GL_RENDERER),
                    glsl_version: gl_str(GL_SHADING_LANGUAGE_VERSION),
                };

                Ok(Self {
                    egl_lib,
                    gl_lib,
                    egl,
                    gl,
                    display,
                    config,
                    context,
                    surface,
                    hidden_window: None,
                    is_window_surface: false,
                    vao,
                    info,
                    shader_map: BTreeMap::new(),
                    program_map: BTreeMap::new(),
                    buffer_map: BTreeMap::new(),
                    texture_map: BTreeMap::new(),
                    framebuffer_map: BTreeMap::new(),
                    renderbuffer_map: BTreeMap::new(),
                    sync_map: BTreeMap::new(),
                    sampler_map: BTreeMap::new(),
                })
            })();

            if init_res.is_err() {
                unsafe {
                    FreeLibrary(gl_lib);
                    FreeLibrary(egl_lib);
                }
            }
            init_res
        }

        pub fn info(&self) -> &AngleProbeInfo {
            &self.info
        }

        fn acquire_current(&self) -> Result<std::sync::MutexGuard<'static, usize>, GlesError> {
            let guard = lock_display_refcount();
            let cur_ctx = unsafe { (self.egl.get_current_context)() };
            let cur_surf = unsafe { (self.egl.get_current_surface)(EGL_DRAW) };
            if (cur_ctx != self.context || cur_surf != self.surface)
                && unsafe {
                    (self.egl.make_current)(self.display, self.surface, self.surface, self.context)
                } == 0
            {
                let code = unsafe { (self.egl.get_error)() };
                return Err(GlesError::AngleError {
                    operation: "eglMakeCurrent",
                    code,
                });
            }
            Ok(guard)
        }

        fn check_gl(&self, operation: &'static str) -> Result<(), GlesError> {
            let code = unsafe { (self.gl.get_error)() };
            if code != 0 {
                return Err(GlesError::GlError { operation, code });
            }
            Ok(())
        }

        fn clear_gl_errors(&self) {
            for _ in 0..16 {
                if unsafe { (self.gl.get_error)() } == 0 {
                    break;
                }
            }
        }

        pub fn create_pbuffer(&mut self, width: u32, height: u32) -> Result<(), GlesError> {
            validate_surface_dims(width, height)?;
            let _guard = lock_display_refcount();
            let attrs = [EGL_WIDTH, width as i32, EGL_HEIGHT, height as i32, EGL_NONE];
            let new_surf = unsafe {
                (self.egl.create_pbuffer_surface)(self.display, self.config, attrs.as_ptr())
            };
            if new_surf.is_null() {
                let code = unsafe { (self.egl.get_error)() };
                return Err(GlesError::AngleError {
                    operation: "eglCreatePbufferSurface",
                    code,
                });
            }
            if unsafe { (self.egl.make_current)(self.display, new_surf, new_surf, self.context) }
                == 0
            {
                let code = unsafe { (self.egl.get_error)() };
                unsafe { (self.egl.destroy_surface)(self.display, new_surf) };
                return Err(GlesError::AngleError {
                    operation: "eglMakeCurrent",
                    code,
                });
            }
            if !self.surface.is_null() {
                unsafe { (self.egl.destroy_surface)(self.display, self.surface) };
            }
            self.hidden_window = None;
            self.is_window_surface = false;
            self.surface = new_surf;
            unsafe {
                (self.gl.bind_vertex_array)(self.vao);
                (self.gl.viewport)(0, 0, width as i32, height as i32);
                (self.gl.disable)(GL_DITHER);
                (self.gl.pixel_storei)(GL_PACK_ALIGNMENT, 1);
                (self.gl.pixel_storei)(GL_UNPACK_ALIGNMENT, 1);
            }
            self.check_gl("create_pbuffer")
        }

        pub fn create_hidden_window_surface(
            &mut self,
            width: u32,
            height: u32,
        ) -> Result<(), GlesError> {
            self.create_window_surface_impl("a64_runtime hidden GLES surface", width, height, false)
                .map(|_| ())
        }

        pub fn create_visible_window_surface(
            &mut self,
            title: &str,
            width: u32,
            height: u32,
        ) -> Result<(u32, u32), GlesError> {
            self.create_window_surface_impl(title, width, height, true)
        }

        pub fn resize_active_window_surface(
            &mut self,
            width: u32,
            height: u32,
        ) -> Result<(u32, u32), GlesError> {
            let Some(visible) = self.hidden_window.as_ref().map(|w| w.visible) else {
                return Ok((width, height));
            };
            self.create_window_surface_impl("", width, height, visible)
        }

        pub fn pump_window_events(
            &mut self,
            queue: &mut InputEventQueue,
        ) -> Result<usize, GlesError> {
            Ok(self
                .hidden_window
                .as_mut()
                .map_or(0, |win| win.pump_events(queue)))
        }

        pub fn close_requested(&self) -> bool {
            self.hidden_window
                .as_ref()
                .is_some_and(|w| w.close_requested)
        }

        pub fn is_window_surface(&self) -> bool {
            self.is_window_surface
        }

        pub fn reset_close_requested(&mut self) {
            if let Some(w) = self.hidden_window.as_mut() {
                w.close_requested = false;
            }
        }

        pub fn take_window_pending_size(&mut self) -> Option<(u32, u32)> {
            self.hidden_window
                .as_mut()
                .and_then(|w| w.pending_size.take())
        }

        pub fn post_window_message(
            &self,
            msg: u32,
            wparam: usize,
            lparam: isize,
        ) -> Result<(), GlesError> {
            let Some(win) = self.hidden_window.as_ref() else {
                return Err(GlesError::AngleUnavailable(
                    "no ANGLE window surface active".to_owned(),
                ));
            };
            if unsafe { PostMessageW(win.hwnd, msg, wparam, lparam) } == 0 {
                let err = unsafe { GetLastError() };
                return Err(GlesError::AngleUnavailable(format!(
                    "PostMessageW failed: Win32 error {err}"
                )));
            }
            Ok(())
        }

        fn create_window_surface_impl(
            &mut self,
            title: &str,
            mut width: u32,
            mut height: u32,
            visible: bool,
        ) -> Result<(u32, u32), GlesError> {
            validate_surface_dims(width, height)?;
            let _guard = lock_display_refcount();

            // Unbind and destroy the previous EGLSurface before resizing/replacing the HWND.
            unsafe {
                (self.egl.make_current)(
                    self.display,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                );
            }
            if !self.surface.is_null() {
                unsafe { (self.egl.destroy_surface)(self.display, self.surface) };
                self.surface = ptr::null_mut();
                self.is_window_surface = false;
            }

            let replace = self
                .hidden_window
                .as_ref()
                .is_none_or(|w| w.visible != visible);
            if replace {
                self.hidden_window = None;
                let win = HiddenWindow::new_with_mode(title, width, height, visible)?;
                if visible {
                    let (cw, ch) = win.client_size()?;
                    width = cw.clamp(1, MAX_SURFACE_DIM);
                    height = ch.clamp(1, MAX_SURFACE_DIM);
                }
                self.hidden_window = Some(win);
            } else if let Some(win) = self.hidden_window.as_ref() {
                win.resize(width, height)?;
                if visible {
                    let (cw, ch) = win.client_size()?;
                    width = cw.clamp(1, MAX_SURFACE_DIM);
                    height = ch.clamp(1, MAX_SURFACE_DIM);
                }
            }
            let hwnd = self.hidden_window.as_ref().expect("just created").hwnd;
            let win_attrs = [EGL_NONE];
            let new_surf = unsafe {
                (self.egl.create_window_surface)(
                    self.display,
                    self.config,
                    hwnd,
                    win_attrs.as_ptr(),
                )
            };
            if new_surf.is_null() {
                let code = unsafe { (self.egl.get_error)() };
                return Err(GlesError::AngleError {
                    operation: "eglCreateWindowSurface",
                    code,
                });
            }

            let (mut sw, mut sh) = (0i32, 0i32);
            if unsafe { (self.egl.query_surface)(self.display, new_surf, EGL_WIDTH, &mut sw) } == 0
                || unsafe { (self.egl.query_surface)(self.display, new_surf, EGL_HEIGHT, &mut sh) }
                    == 0
            {
                let code = unsafe { (self.egl.get_error)() };
                unsafe { (self.egl.destroy_surface)(self.display, new_surf) };
                return Err(GlesError::AngleError {
                    operation: "eglQuerySurface",
                    code,
                });
            }
            if (sw, sh) != (width as i32, height as i32) {
                unsafe { (self.egl.destroy_surface)(self.display, new_surf) };
                return Err(GlesError::AngleUnavailable(format!(
                    "EGL window surface extent {sw}x{sh} != requested {width}x{height}"
                )));
            }

            if unsafe { (self.egl.make_current)(self.display, new_surf, new_surf, self.context) }
                == 0
            {
                let code = unsafe { (self.egl.get_error)() };
                unsafe { (self.egl.destroy_surface)(self.display, new_surf) };
                return Err(GlesError::AngleError {
                    operation: "eglMakeCurrent",
                    code,
                });
            }
            self.surface = new_surf;
            self.is_window_surface = true;
            unsafe {
                (self.gl.bind_vertex_array)(self.vao);
                (self.gl.viewport)(0, 0, width as i32, height as i32);
                (self.gl.disable)(GL_DITHER);
                (self.gl.pixel_storei)(GL_PACK_ALIGNMENT, 1);
                (self.gl.pixel_storei)(GL_UNPACK_ALIGNMENT, 1);
            }
            self.check_gl("create_hidden_window_surface")?;
            Ok((width, height))
        }

        pub fn swap_buffers(&mut self) -> Result<(), GlesError> {
            if !self.is_window_surface || self.surface.is_null() {
                return Err(GlesError::AngleUnavailable(
                    "no ANGLE window surface active for eglSwapBuffers".to_owned(),
                ));
            }
            let _guard = self.acquire_current()?;
            if unsafe { (self.egl.swap_buffers)(self.display, self.surface) } == 0 {
                let code = unsafe { (self.egl.get_error)() };
                return Err(GlesError::AngleError {
                    operation: "eglSwapBuffers",
                    code,
                });
            }
            Ok(())
        }

        pub fn window_is_hidden(&self) -> Option<bool> {
            self.hidden_window.as_ref().map(HiddenWindow::is_hidden)
        }

        pub fn swap_interval(&mut self, interval: i32) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            if unsafe { (self.egl.swap_interval)(self.display, interval) } == 0 {
                let code = unsafe { (self.egl.get_error)() };
                return Err(GlesError::AngleError {
                    operation: "eglSwapInterval",
                    code,
                });
            }
            Ok(())
        }

        pub fn viewport(
            &mut self,
            x: u32,
            y: u32,
            width: u32,
            height: u32,
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe { (self.gl.viewport)(x as i32, y as i32, width as i32, height as i32) };
            self.check_gl("glViewport")
        }

        pub fn scissor(
            &mut self,
            x: u32,
            y: u32,
            width: u32,
            height: u32,
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe { (self.gl.scissor)(x as i32, y as i32, width as i32, height as i32) };
            self.check_gl("glScissor")
        }

        pub fn set_scissor_test(&mut self, enabled: bool) {
            if let Ok(_guard) = self.acquire_current() {
                unsafe {
                    if enabled {
                        (self.gl.enable)(GL_SCISSOR_TEST);
                    } else {
                        (self.gl.disable)(GL_SCISSOR_TEST);
                    }
                }
            }
        }

        pub fn set_blend_enabled(&mut self, enabled: bool) {
            if let Ok(_guard) = self.acquire_current() {
                unsafe {
                    if enabled {
                        (self.gl.enable)(GL_BLEND);
                    } else {
                        (self.gl.disable)(GL_BLEND);
                    }
                }
            }
        }

        pub fn set_blend_func(&mut self, src: BlendFactor, dst: BlendFactor) {
            if let Ok(_guard) = self.acquire_current() {
                unsafe { (self.gl.blend_func)(src.to_gl(), dst.to_gl()) };
            }
        }

        pub fn blend_func_separate(
            &mut self,
            src_rgb: BlendFactor,
            dst_rgb: BlendFactor,
            src_alpha: BlendFactor,
            dst_alpha: BlendFactor,
        ) {
            if let Ok(_guard) = self.acquire_current() {
                unsafe {
                    (self.gl.blend_func_separate)(
                        src_rgb.to_gl(),
                        dst_rgb.to_gl(),
                        src_alpha.to_gl(),
                        dst_alpha.to_gl(),
                    );
                }
            }
        }

        pub fn set_cull_face_enabled(&mut self, enabled: bool) {
            if let Ok(_guard) = self.acquire_current() {
                unsafe {
                    if enabled {
                        (self.gl.enable)(GL_CULL_FACE);
                    } else {
                        (self.gl.disable)(GL_CULL_FACE);
                    }
                }
            }
        }

        pub fn cull_face(&mut self, mode: CullMode) {
            if let Ok(_guard) = self.acquire_current() {
                unsafe { (self.gl.cull_face)(mode.to_gl()) };
            }
        }

        pub fn front_face(&mut self, winding: FrontFace) {
            if let Ok(_guard) = self.acquire_current() {
                unsafe { (self.gl.front_face)(winding.to_gl()) };
            }
        }

        pub fn vertex_attrib_divisor(
            &mut self,
            location: u32,
            divisor: u32,
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe {
                (self.gl.bind_vertex_array)(self.vao);
                (self.gl.vertex_attrib_divisor)(location, divisor);
            }
            self.check_gl("glVertexAttribDivisor")
        }

        pub fn draw_arrays_instanced(
            &mut self,
            mode: DrawMode,
            first: u32,
            count: u32,
            instance_count: u32,
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe {
                (self.gl.bind_vertex_array)(self.vao);
                (self.gl.draw_arrays_instanced)(
                    mode.to_gl(),
                    first as i32,
                    count as i32,
                    instance_count as i32,
                );
            }
            self.check_gl("glDrawArraysInstanced")
        }

        pub fn draw_elements_instanced(
            &mut self,
            mode: DrawMode,
            count: u32,
            index_type: IndexType,
            byte_offset: usize,
            instance_count: u32,
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe {
                (self.gl.bind_vertex_array)(self.vao);
                (self.gl.draw_elements_instanced)(
                    mode.to_gl(),
                    count as i32,
                    index_type.to_gl(),
                    byte_offset as *const c_void,
                    instance_count as i32,
                );
            }
            self.check_gl("glDrawElementsInstanced")
        }

        pub fn set_depth_test(&mut self, enabled: bool) {
            if let Ok(_guard) = self.acquire_current() {
                unsafe {
                    if enabled {
                        (self.gl.enable)(GL_DEPTH_TEST);
                    } else {
                        (self.gl.disable)(GL_DEPTH_TEST);
                    }
                }
            }
        }

        pub fn set_depth_mask(&mut self, write: bool) {
            if let Ok(_guard) = self.acquire_current() {
                unsafe { (self.gl.depth_mask)(u8::from(write)) };
            }
        }

        pub fn set_depth_func(&mut self, func: DepthFunc) {
            if let Ok(_guard) = self.acquire_current() {
                unsafe { (self.gl.depth_func)(func.to_gl()) };
            }
        }

        pub fn depth_range_f(&mut self, near: f32, far: f32) {
            if let Ok(_guard) = self.acquire_current() {
                unsafe { (self.gl.depth_rangef)(near, far) };
            }
        }

        pub fn polygon_offset(&mut self, factor: f32, units: f32) {
            if let Ok(_guard) = self.acquire_current() {
                unsafe { (self.gl.polygon_offset)(factor, units) };
            }
        }

        pub fn set_polygon_offset_fill(&mut self, enabled: bool) {
            if let Ok(_guard) = self.acquire_current() {
                unsafe {
                    if enabled {
                        (self.gl.enable)(GL_POLYGON_OFFSET_FILL);
                    } else {
                        (self.gl.disable)(GL_POLYGON_OFFSET_FILL);
                    }
                }
            }
        }

        pub fn set_stencil_test(&mut self, enabled: bool) {
            if let Ok(_guard) = self.acquire_current() {
                unsafe {
                    if enabled {
                        (self.gl.enable)(GL_STENCIL_TEST);
                    } else {
                        (self.gl.disable)(GL_STENCIL_TEST);
                    }
                }
            }
        }

        pub fn stencil_func(&mut self, func: StencilFunc, reference: i32, mask: u32) {
            if let Ok(_guard) = self.acquire_current() {
                unsafe { (self.gl.stencil_func)(func.to_gl(), reference, mask) };
            }
        }

        pub fn stencil_op(&mut self, sfail: StencilOp, dpfail: StencilOp, dppass: StencilOp) {
            if let Ok(_guard) = self.acquire_current() {
                unsafe { (self.gl.stencil_op)(sfail.to_gl(), dpfail.to_gl(), dppass.to_gl()) };
            }
        }

        pub fn stencil_mask(&mut self, mask: u32) {
            if let Ok(_guard) = self.acquire_current() {
                unsafe { (self.gl.stencil_mask)(mask) };
            }
        }

        pub fn clear_stencil(&mut self, s: i32) {
            if let Ok(_guard) = self.acquire_current() {
                unsafe { (self.gl.clear_stencil)(s) };
            }
        }

        pub fn set_color_mask(&mut self, r: bool, g: bool, b: bool, a: bool) {
            if let Ok(_guard) = self.acquire_current() {
                unsafe { (self.gl.color_mask)(u8::from(r), u8::from(g), u8::from(b), u8::from(a)) };
            }
        }

        pub fn clear_color(&mut self, r: f32, g: f32, b: f32, a: f32) {
            if let Ok(_guard) = self.acquire_current() {
                unsafe { (self.gl.clear_color)(r, g, b, a) };
            }
        }

        pub fn clear_depth(&mut self, depth: f32) {
            if let Ok(_guard) = self.acquire_current() {
                unsafe { (self.gl.clear_depthf)(clamp01(depth)) };
            }
        }

        pub fn clear(&mut self, color: bool, depth: bool, stencil: bool) -> Result<(), GlesError> {
            let mut mask = 0u32;
            if color {
                mask |= GL_COLOR_BUFFER_BIT;
            }
            if depth {
                mask |= GL_DEPTH_BUFFER_BIT;
            }
            if stencil {
                mask |= GL_STENCIL_BUFFER_BIT;
            }
            if mask == 0 {
                return Ok(());
            }
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe { (self.gl.clear)(mask) };
            self.check_gl("glClear")
        }

        pub fn get_error_code(&self) -> u32 {
            let Ok(_guard) = self.acquire_current() else {
                return GL_NO_ERROR;
            };
            unsafe { (self.gl.get_error)() }
        }

        pub fn get_integer_v(&self, pname: GlesCap) -> Result<i32, GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            let mut val = 0i32;
            unsafe { (self.gl.get_integerv)(pname.to_gl(), &mut val) };
            self.check_gl("glGetIntegerv")?;
            Ok(val)
        }

        pub fn get_string(&self, name: GlesStringName) -> Result<String, GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            let ptr = unsafe { (self.gl.get_string)(name.to_gl()) };
            self.check_gl("glGetString")?;
            if ptr.is_null() {
                return Ok(String::new());
            }
            Ok(unsafe { CStr::from_ptr(ptr) }
                .to_string_lossy()
                .into_owned())
        }

        pub fn bind_buffer_base(
            &mut self,
            target: BufferTarget,
            index: u32,
            guest_buf_id: Option<u32>,
        ) -> Result<(), GlesError> {
            let obj = match guest_buf_id {
                Some(id) => *self
                    .buffer_map
                    .get(&id)
                    .ok_or(GlesError::InvalidBuffer(id))?,
                None => 0,
            };
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe { (self.gl.bind_buffer_base)(target.to_gl(), index, obj) };
            self.check_gl("glBindBufferBase")
        }

        pub fn bind_buffer_range(
            &mut self,
            target: BufferTarget,
            index: u32,
            guest_buf_id: Option<u32>,
            offset: usize,
            size: usize,
        ) -> Result<(), GlesError> {
            let obj = match guest_buf_id {
                Some(id) => *self
                    .buffer_map
                    .get(&id)
                    .ok_or(GlesError::InvalidBuffer(id))?,
                None => 0,
            };
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe {
                (self.gl.bind_buffer_range)(
                    target.to_gl(),
                    index,
                    obj,
                    offset as isize,
                    size as isize,
                );
            }
            self.check_gl("glBindBufferRange")
        }

        pub fn get_uniform_block_index(
            &self,
            guest_prog_id: u32,
            name: &str,
        ) -> Result<u32, GlesError> {
            let prog = *self
                .program_map
                .get(&guest_prog_id)
                .ok_or(GlesError::InvalidProgram(guest_prog_id))?;
            let cname = CString::new(name)
                .map_err(|_| GlesError::InvalidAttribSpec("uniform block name contains NUL"))?;
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            let idx = unsafe { (self.gl.get_uniform_block_index)(prog, cname.as_ptr()) };
            self.check_gl("glGetUniformBlockIndex")?;
            Ok(idx)
        }

        pub fn uniform_block_binding(
            &mut self,
            guest_prog_id: u32,
            block_index: u32,
            binding: u32,
        ) -> Result<(), GlesError> {
            let prog = *self
                .program_map
                .get(&guest_prog_id)
                .ok_or(GlesError::InvalidProgram(guest_prog_id))?;
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe { (self.gl.uniform_block_binding)(prog, block_index, binding) };
            self.check_gl("glUniformBlockBinding")
        }

        pub fn draw_buffers(&mut self, bufs: &[u32]) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe { (self.gl.draw_buffers)(bufs.len() as i32, bufs.as_ptr()) };
            self.check_gl("glDrawBuffers")
        }

        pub fn clear_buffer_fv(
            &mut self,
            buffer: u32,
            drawbuffer: i32,
            values: &[f32],
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe { (self.gl.clear_buffer_fv)(buffer, drawbuffer, values.as_ptr()) };
            self.check_gl("glClearBufferfv")
        }

        pub fn compile_shader_for_id(
            &mut self,
            guest_id: u32,
            kind: ShaderKind,
            source: &str,
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            let obj = unsafe { (self.gl.create_shader)(kind.to_gl()) };
            if obj == 0 {
                return Err(GlesError::AngleError {
                    operation: "glCreateShader",
                    code: EGL_SUCCESS,
                });
            }
            let src_ptr = source.as_ptr().cast::<c_char>();
            let src_len = source.len() as i32;
            let mut status = 0i32;
            unsafe {
                (self.gl.shader_source)(obj, 1, &src_ptr, &src_len);
                (self.gl.compile_shader)(obj);
                (self.gl.get_shaderiv)(obj, GL_COMPILE_STATUS, &mut status);
            }
            if status != 1 {
                let mut log = vec![0u8; 4096];
                let mut written = 0i32;
                unsafe {
                    (self.gl.get_shader_info_log)(
                        obj,
                        log.len() as i32,
                        &mut written,
                        log.as_mut_ptr().cast(),
                    );
                    (self.gl.delete_shader)(obj);
                }
                let msg = String::from_utf8_lossy(&log[..written.max(0) as usize]).into_owned();
                return Err(GlesError::ShaderCompileFailed(msg));
            }
            self.shader_map.insert(guest_id, obj);
            self.check_gl("compile_shader")
        }

        pub fn delete_shader_for_id(&mut self, guest_id: u32) {
            if let Some(obj) = self.shader_map.remove(&guest_id)
                && let Ok(_guard) = self.acquire_current()
            {
                unsafe { (self.gl.delete_shader)(obj) };
            }
        }

        pub fn create_program_for_id(
            &mut self,
            guest_id: u32,
            vs_id: u32,
            fs_id: u32,
        ) -> Result<(), GlesError> {
            let vs = *self
                .shader_map
                .get(&vs_id)
                .ok_or(GlesError::InvalidShader(vs_id))?;
            let fs = *self
                .shader_map
                .get(&fs_id)
                .ok_or(GlesError::InvalidShader(fs_id))?;
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            let prog = unsafe { (self.gl.create_program)() };
            if prog == 0 {
                return Err(GlesError::ProgramLinkFailed("glCreateProgram returned 0"));
            }
            let mut status = 0i32;
            unsafe {
                (self.gl.attach_shader)(prog, vs);
                (self.gl.attach_shader)(prog, fs);
                (self.gl.link_program)(prog);
                (self.gl.get_programiv)(prog, GL_LINK_STATUS, &mut status);
            }
            if status != 1 {
                let mut log = vec![0u8; 4096];
                let mut written = 0i32;
                unsafe {
                    (self.gl.get_program_info_log)(
                        prog,
                        log.len() as i32,
                        &mut written,
                        log.as_mut_ptr().cast(),
                    );
                    (self.gl.delete_program)(prog);
                }
                let msg = String::from_utf8_lossy(&log[..written.max(0) as usize]).into_owned();
                return Err(GlesError::ProgramLinkError(msg));
            }
            self.program_map.insert(guest_id, prog);
            self.check_gl("create_program")
        }

        pub fn delete_program_for_id(&mut self, guest_id: u32) {
            if let Some(obj) = self.program_map.remove(&guest_id)
                && let Ok(_guard) = self.acquire_current()
            {
                unsafe { (self.gl.delete_program)(obj) };
            }
        }

        pub fn use_program_for_id(&mut self, guest_id: u32) -> Result<(), GlesError> {
            let prog = *self
                .program_map
                .get(&guest_id)
                .ok_or(GlesError::InvalidProgram(guest_id))?;
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe { (self.gl.use_program)(prog) };
            self.check_gl("glUseProgram")
        }

        pub fn upload_buffer_for_id(
            &mut self,
            guest_id: u32,
            target: BufferTarget,
            bytes: &[u8],
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            let mut obj = 0u32;
            unsafe {
                (self.gl.gen_buffers)(1, &mut obj);
                (self.gl.bind_buffer)(target.to_gl(), obj);
                (self.gl.buffer_data)(
                    target.to_gl(),
                    bytes.len() as isize,
                    bytes.as_ptr().cast(),
                    GL_STATIC_DRAW,
                );
            }
            self.buffer_map.insert(guest_id, obj);
            self.check_gl("glBufferData")
        }

        pub fn delete_buffer_for_id(&mut self, guest_id: u32) {
            if let Some(obj) = self.buffer_map.remove(&guest_id)
                && let Ok(_guard) = self.acquire_current()
            {
                unsafe { (self.gl.delete_buffers)(1, &obj) };
            }
        }

        pub fn bind_buffer_for_id(
            &mut self,
            target: BufferTarget,
            guest_id: Option<u32>,
        ) -> Result<(), GlesError> {
            let obj = match guest_id {
                Some(id) => *self
                    .buffer_map
                    .get(&id)
                    .ok_or(GlesError::InvalidBuffer(id))?,
                None => 0,
            };
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe { (self.gl.bind_buffer)(target.to_gl(), obj) };
            self.check_gl("glBindBuffer")
        }

        pub fn vertex_attrib_pointer(
            &mut self,
            location: u32,
            size: u8,
            stride: usize,
            offset: usize,
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe {
                (self.gl.bind_vertex_array)(self.vao);
                (self.gl.vertex_attrib_pointer)(
                    location,
                    i32::from(size),
                    GL_FLOAT,
                    0,
                    stride as i32,
                    offset as *const c_void,
                );
            }
            self.check_gl("glVertexAttribPointer")
        }

        pub fn vertex_attrib_i_pointer(
            &mut self,
            location: u32,
            size: u8,
            data_type: IntAttribType,
            stride: usize,
            offset: usize,
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe {
                (self.gl.bind_vertex_array)(self.vao);
                (self.gl.vertex_attrib_i_pointer)(
                    location,
                    i32::from(size),
                    data_type.to_gl(),
                    stride as i32,
                    offset as *const c_void,
                );
            }
            self.check_gl("glVertexAttribIPointer")
        }

        pub fn tex_storage_2d_for_id(
            &mut self,
            guest_id: u32,
            levels: u32,
            format: TextureStorageFormat,
            width: u32,
            height: u32,
            params: TextureParams,
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            let mut obj = 0u32;
            unsafe {
                (self.gl.gen_textures)(1, &mut obj);
                (self.gl.bind_texture)(GL_TEXTURE_2D, obj);
                (self.gl.tex_storage_2d)(
                    GL_TEXTURE_2D,
                    levels as i32,
                    format.to_gl(),
                    width as i32,
                    height as i32,
                );
                (self.gl.tex_parameteri)(
                    GL_TEXTURE_2D,
                    GL_TEXTURE_MIN_FILTER,
                    params.min_filter as i32,
                );
                (self.gl.tex_parameteri)(
                    GL_TEXTURE_2D,
                    GL_TEXTURE_MAG_FILTER,
                    params.mag_filter as i32,
                );
                (self.gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, params.wrap_s as i32);
                (self.gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, params.wrap_t as i32);
            }
            let res = self.check_gl("glTexStorage2D");
            if res.is_ok() {
                self.texture_map.insert(guest_id, obj);
            } else if obj != 0 {
                unsafe { (self.gl.delete_textures)(1, &obj) };
            }
            res
        }

        pub fn fence_sync_for_id(&mut self, guest_id: u32) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            let handle = unsafe { (self.gl.fence_sync)(GL_SYNC_GPU_COMMANDS_COMPLETE, 0) };
            if handle.is_null() {
                let code = unsafe { (self.gl.get_error)() };
                return Err(GlesError::AngleError {
                    operation: "glFenceSync",
                    code: code as i32,
                });
            }
            self.sync_map.insert(guest_id, handle);
            self.check_gl("glFenceSync")
        }

        pub fn client_wait_sync(
            &mut self,
            guest_id: u32,
            flags: u32,
            timeout_ns: u64,
        ) -> Result<SyncStatus, GlesError> {
            let handle = *self
                .sync_map
                .get(&guest_id)
                .ok_or(GlesError::InvalidAttribSpec("unknown sync handle"))?;
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            let raw = unsafe { (self.gl.client_wait_sync)(handle, flags, timeout_ns) };
            self.check_gl("glClientWaitSync")?;
            Ok(SyncStatus::from_gl(raw))
        }

        pub fn delete_sync_for_id(&mut self, guest_id: u32) {
            if let Some(handle) = self.sync_map.remove(&guest_id)
                && let Ok(_guard) = self.acquire_current()
            {
                unsafe { (self.gl.delete_sync)(handle) };
            }
        }

        pub fn gen_sampler_for_id(&mut self, guest_id: u32) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            let mut obj = 0u32;
            unsafe { (self.gl.gen_samplers)(1, &mut obj) };
            self.check_gl("glGenSamplers")?;
            if obj == 0 {
                return Err(GlesError::AngleError {
                    operation: "glGenSamplers",
                    code: EGL_SUCCESS,
                });
            }
            self.sampler_map.insert(guest_id, obj);
            Ok(())
        }

        pub fn delete_sampler_for_id(&mut self, guest_id: u32) {
            if let Some(obj) = self.sampler_map.remove(&guest_id)
                && let Ok(_guard) = self.acquire_current()
            {
                unsafe { (self.gl.delete_samplers)(1, &obj) };
            }
        }

        pub fn bind_sampler(
            &mut self,
            unit: u32,
            guest_sampler_id: Option<u32>,
        ) -> Result<(), GlesError> {
            let obj = match guest_sampler_id {
                Some(id) => *self
                    .sampler_map
                    .get(&id)
                    .ok_or(GlesError::InvalidAttribSpec("unknown sampler handle"))?,
                None => 0,
            };
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe { (self.gl.bind_sampler)(unit, obj) };
            self.check_gl("glBindSampler")
        }

        pub fn sampler_parameter_i(
            &mut self,
            guest_sampler_id: u32,
            pname: u32,
            value: i32,
        ) -> Result<(), GlesError> {
            let obj = *self
                .sampler_map
                .get(&guest_sampler_id)
                .ok_or(GlesError::InvalidAttribSpec("unknown sampler handle"))?;
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe { (self.gl.sampler_parameteri)(obj, pname, value) };
            self.check_gl("glSamplerParameteri")
        }

        pub fn tex_parameter_f_for_id(
            &mut self,
            guest_tex_id: u32,
            pname: u32,
            value: f32,
        ) -> Result<(), GlesError> {
            let obj = *self
                .texture_map
                .get(&guest_tex_id)
                .ok_or(GlesError::InvalidTexture(guest_tex_id))?;
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe {
                (self.gl.bind_texture)(GL_TEXTURE_2D, obj);
                (self.gl.tex_parameterf)(GL_TEXTURE_2D, pname, value);
            }
            self.check_gl("glTexParameterf")
        }

        pub fn pixel_store_i(&mut self, pname: u32, param: i32) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe { (self.gl.pixel_storei)(pname, param) };
            self.check_gl("glPixelStorei")
        }

        pub fn get_string_i(&self, name: u32, index: u32) -> Result<String, GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            let ptr = unsafe { (self.gl.get_stringi)(name, index) };
            self.check_gl("glGetStringi")?;
            if ptr.is_null() {
                return Err(GlesError::InvalidAttribSpec("glGetStringi returned null"));
            }
            Ok(unsafe { CStr::from_ptr(ptr) }
                .to_string_lossy()
                .into_owned())
        }

        pub fn get_config_attrib(&self, attribute: u32) -> Result<i32, GlesError> {
            let mut val = 0i32;
            let ok = unsafe {
                (self.egl.get_config_attrib)(self.display, self.config, attribute as i32, &mut val)
            };
            if ok == 0 {
                let code = unsafe { (self.egl.get_error)() };
                return Err(GlesError::AngleError {
                    operation: "eglGetConfigAttrib",
                    code,
                });
            }
            Ok(val)
        }

        pub fn bind_attrib_location(
            &mut self,
            guest_prog_id: u32,
            index: u32,
            name: &str,
        ) -> Result<(), GlesError> {
            let prog = *self
                .program_map
                .get(&guest_prog_id)
                .ok_or(GlesError::InvalidProgram(guest_prog_id))?;
            let cname = CString::new(name)
                .map_err(|_| GlesError::InvalidUniform("attrib name contains NUL"))?;
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe { (self.gl.bind_attrib_location)(prog, index, cname.as_ptr()) };
            self.check_gl("glBindAttribLocation")
        }

        pub fn get_active_uniform(
            &self,
            guest_prog_id: u32,
            index: u32,
        ) -> Result<ActiveUniformInfo, GlesError> {
            let prog = *self
                .program_map
                .get(&guest_prog_id)
                .ok_or(GlesError::InvalidProgram(guest_prog_id))?;
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            let mut len = 0i32;
            let mut size = 0i32;
            let mut gl_type = 0u32;
            let mut buf = [0u8; 256];
            unsafe {
                (self.gl.get_active_uniform)(
                    prog,
                    index,
                    buf.len() as i32,
                    &mut len,
                    &mut size,
                    &mut gl_type,
                    buf.as_mut_ptr().cast(),
                );
            }
            self.check_gl("glGetActiveUniform")?;
            let name = String::from_utf8_lossy(&buf[..len.max(0) as usize]).into_owned();
            Ok(ActiveUniformInfo {
                name,
                size,
                gl_type,
            })
        }

        pub fn get_uniform_location(
            &self,
            guest_prog_id: u32,
            name: &str,
        ) -> Result<i32, GlesError> {
            let _guard = self.acquire_current()?;
            self.uniform_loc(guest_prog_id, name)
        }

        pub fn release_shader_compiler(&mut self) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe { (self.gl.release_shader_compiler)() };
            self.check_gl("glReleaseShaderCompiler")
        }

        pub fn tex_parameter_fv_for_id(
            &mut self,
            guest_tex_id: u32,
            pname: u32,
            values: &[f32],
        ) -> Result<(), GlesError> {
            let obj = *self
                .texture_map
                .get(&guest_tex_id)
                .ok_or(GlesError::InvalidTexture(guest_tex_id))?;
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe {
                (self.gl.bind_texture)(GL_TEXTURE_2D, obj);
                (self.gl.tex_parameterfv)(GL_TEXTURE_2D, pname, values.as_ptr());
            }
            self.check_gl("glTexParameterfv")
        }

        pub fn compressed_tex_image_2d_for_id(
            &mut self,
            guest_id: u32,
            level: i32,
            internal_format: u32,
            width: u32,
            height: u32,
            bytes: &[u8],
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            let mut obj = 0u32;
            unsafe {
                (self.gl.gen_textures)(1, &mut obj);
                (self.gl.bind_texture)(GL_TEXTURE_2D, obj);
                (self.gl.compressed_tex_image_2d)(
                    GL_TEXTURE_2D,
                    level,
                    internal_format,
                    width as i32,
                    height as i32,
                    0,
                    bytes.len() as i32,
                    bytes.as_ptr().cast(),
                );
            }
            let res = self.check_gl("glCompressedTexImage2D");
            if res.is_ok() {
                self.texture_map.insert(guest_id, obj);
            } else if obj != 0 {
                unsafe { (self.gl.delete_textures)(1, &obj) };
            }
            res
        }

        #[allow(clippy::too_many_arguments)]
        pub fn compressed_tex_sub_image_2d_for_id(
            &mut self,
            guest_id: u32,
            level: i32,
            xoffset: u32,
            yoffset: u32,
            width: u32,
            height: u32,
            format: u32,
            bytes: &[u8],
        ) -> Result<(), GlesError> {
            let obj = *self
                .texture_map
                .get(&guest_id)
                .ok_or(GlesError::InvalidTexture(guest_id))?;
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe {
                (self.gl.bind_texture)(GL_TEXTURE_2D, obj);
                (self.gl.compressed_tex_sub_image_2d)(
                    GL_TEXTURE_2D,
                    level,
                    xoffset as i32,
                    yoffset as i32,
                    width as i32,
                    height as i32,
                    format,
                    bytes.len() as i32,
                    bytes.as_ptr().cast(),
                );
            }
            self.check_gl("glCompressedTexSubImage2D")
        }

        #[allow(clippy::too_many_arguments)]
        pub fn copy_tex_sub_image_2d_for_id(
            &mut self,
            guest_id: u32,
            level: i32,
            xoffset: u32,
            yoffset: u32,
            x: u32,
            y: u32,
            width: u32,
            height: u32,
        ) -> Result<(), GlesError> {
            let obj = *self
                .texture_map
                .get(&guest_id)
                .ok_or(GlesError::InvalidTexture(guest_id))?;
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe {
                (self.gl.bind_texture)(GL_TEXTURE_2D, obj);
                (self.gl.copy_tex_sub_image_2d)(
                    GL_TEXTURE_2D,
                    level,
                    xoffset as i32,
                    yoffset as i32,
                    x as i32,
                    y as i32,
                    width as i32,
                    height as i32,
                );
            }
            self.check_gl("glCopyTexSubImage2D")
        }

        pub fn read_buffer(&mut self, mode: u32) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe { (self.gl.read_buffer)(mode) };
            self.check_gl("glReadBuffer")
        }

        pub fn enable_vertex_attrib_array(
            &mut self,
            location: u32,
            enabled: bool,
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe {
                (self.gl.bind_vertex_array)(self.vao);
                if enabled {
                    (self.gl.enable_vertex_attrib_array)(location);
                } else {
                    (self.gl.disable_vertex_attrib_array)(location);
                }
            }
            self.check_gl("enable_vertex_attrib_array")
        }

        pub fn upload_texture_for_id(
            &mut self,
            guest_id: u32,
            width: u32,
            height: u32,
            rgba8: &[u8],
            params: TextureParams,
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            let mut obj = 0u32;
            unsafe {
                (self.gl.gen_textures)(1, &mut obj);
                (self.gl.bind_texture)(GL_TEXTURE_2D, obj);
                (self.gl.tex_image_2d)(
                    GL_TEXTURE_2D,
                    0,
                    GL_RGBA as i32,
                    width as i32,
                    height as i32,
                    0,
                    GL_RGBA,
                    GL_UNSIGNED_BYTE,
                    rgba8.as_ptr().cast(),
                );
                (self.gl.tex_parameteri)(
                    GL_TEXTURE_2D,
                    GL_TEXTURE_MIN_FILTER,
                    params.min_filter as i32,
                );
                (self.gl.tex_parameteri)(
                    GL_TEXTURE_2D,
                    GL_TEXTURE_MAG_FILTER,
                    params.mag_filter as i32,
                );
                (self.gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, params.wrap_s as i32);
                (self.gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, params.wrap_t as i32);
            }
            self.texture_map.insert(guest_id, obj);
            self.check_gl("glTexImage2D")
        }

        pub fn upload_depth_texture_for_id(
            &mut self,
            guest_id: u32,
            width: u32,
            height: u32,
            depth24: bool,
            params: TextureParams,
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            let (internal_fmt, ty) = if depth24 {
                (GL_DEPTH_COMPONENT24 as i32, GL_UNSIGNED_INT)
            } else {
                (GL_DEPTH_COMPONENT16 as i32, GL_UNSIGNED_SHORT)
            };
            let mut obj = 0u32;
            unsafe {
                (self.gl.gen_textures)(1, &mut obj);
                (self.gl.bind_texture)(GL_TEXTURE_2D, obj);
                (self.gl.tex_image_2d)(
                    GL_TEXTURE_2D,
                    0,
                    internal_fmt,
                    width as i32,
                    height as i32,
                    0,
                    GL_DEPTH_COMPONENT,
                    ty,
                    ptr::null(),
                );
                (self.gl.tex_parameteri)(
                    GL_TEXTURE_2D,
                    GL_TEXTURE_MIN_FILTER,
                    params.min_filter as i32,
                );
                (self.gl.tex_parameteri)(
                    GL_TEXTURE_2D,
                    GL_TEXTURE_MAG_FILTER,
                    params.mag_filter as i32,
                );
                (self.gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, params.wrap_s as i32);
                (self.gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, params.wrap_t as i32);
            }
            let res = self.check_gl("glTexImage2D(depth)");
            if res.is_ok() {
                self.texture_map.insert(guest_id, obj);
            } else if obj != 0 {
                unsafe { (self.gl.delete_textures)(1, &obj) };
            }
            res
        }

        pub fn tex_sub_image_for_id(
            &mut self,
            guest_id: u32,
            x: u32,
            y: u32,
            width: u32,
            height: u32,
            rgba8: &[u8],
        ) -> Result<(), GlesError> {
            let obj = *self
                .texture_map
                .get(&guest_id)
                .ok_or(GlesError::InvalidTexture(guest_id))?;
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe {
                (self.gl.bind_texture)(GL_TEXTURE_2D, obj);
                (self.gl.tex_sub_image_2d)(
                    GL_TEXTURE_2D,
                    0,
                    x as i32,
                    y as i32,
                    width as i32,
                    height as i32,
                    GL_RGBA,
                    GL_UNSIGNED_BYTE,
                    rgba8.as_ptr().cast(),
                );
            }
            self.check_gl("glTexSubImage2D")
        }

        pub fn set_texture_params_for_id(
            &mut self,
            guest_id: u32,
            params: TextureParams,
        ) -> Result<(), GlesError> {
            let obj = *self
                .texture_map
                .get(&guest_id)
                .ok_or(GlesError::InvalidTexture(guest_id))?;
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe {
                (self.gl.bind_texture)(GL_TEXTURE_2D, obj);
                (self.gl.tex_parameteri)(
                    GL_TEXTURE_2D,
                    GL_TEXTURE_MIN_FILTER,
                    params.min_filter as i32,
                );
                (self.gl.tex_parameteri)(
                    GL_TEXTURE_2D,
                    GL_TEXTURE_MAG_FILTER,
                    params.mag_filter as i32,
                );
                (self.gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, params.wrap_s as i32);
                (self.gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, params.wrap_t as i32);
            }
            self.check_gl("glTexParameteri")
        }

        pub fn delete_texture_for_id(&mut self, guest_id: u32) {
            if let Some(obj) = self.texture_map.remove(&guest_id)
                && let Ok(_guard) = self.acquire_current()
            {
                unsafe { (self.gl.delete_textures)(1, &obj) };
            }
        }

        pub fn active_texture(&mut self, unit: u32) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe { (self.gl.active_texture)(GL_TEXTURE0 + unit) };
            self.check_gl("glActiveTexture")
        }

        pub fn bind_texture_for_id(&mut self, guest_id: Option<u32>) -> Result<(), GlesError> {
            let obj = match guest_id {
                Some(id) => *self
                    .texture_map
                    .get(&id)
                    .ok_or(GlesError::InvalidTexture(id))?,
                None => 0,
            };
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe { (self.gl.bind_texture)(GL_TEXTURE_2D, obj) };
            self.check_gl("glBindTexture")
        }

        fn uniform_loc(&self, guest_prog_id: u32, name: &str) -> Result<i32, GlesError> {
            let prog = *self
                .program_map
                .get(&guest_prog_id)
                .ok_or(GlesError::InvalidProgram(guest_prog_id))?;
            let c_name =
                CString::new(name).map_err(|_| GlesError::InvalidUniform("NUL byte in name"))?;
            Ok(unsafe { (self.gl.get_uniform_location)(prog, c_name.as_ptr()) })
        }

        pub fn set_uniform_1i(
            &mut self,
            guest_prog_id: u32,
            name: &str,
            value: i32,
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            let loc = self.uniform_loc(guest_prog_id, name)?;
            if loc >= 0 {
                self.clear_gl_errors();
                unsafe { (self.gl.uniform_1i)(loc, value) };
                self.check_gl("glUniform1i")?;
            }
            Ok(())
        }

        pub fn set_uniform_1f(
            &mut self,
            guest_prog_id: u32,
            name: &str,
            value: f32,
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            let loc = self.uniform_loc(guest_prog_id, name)?;
            if loc >= 0 {
                self.clear_gl_errors();
                unsafe { (self.gl.uniform_1f)(loc, value) };
                self.check_gl("glUniform1f")?;
            }
            Ok(())
        }

        pub fn set_uniform_2f(
            &mut self,
            guest_prog_id: u32,
            name: &str,
            value: [f32; 2],
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            let loc = self.uniform_loc(guest_prog_id, name)?;
            if loc >= 0 {
                self.clear_gl_errors();
                unsafe { (self.gl.uniform_2f)(loc, value[0], value[1]) };
                self.check_gl("glUniform2f")?;
            }
            Ok(())
        }

        pub fn set_uniform_3f(
            &mut self,
            guest_prog_id: u32,
            name: &str,
            value: [f32; 3],
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            let loc = self.uniform_loc(guest_prog_id, name)?;
            if loc >= 0 {
                self.clear_gl_errors();
                unsafe { (self.gl.uniform_3f)(loc, value[0], value[1], value[2]) };
                self.check_gl("glUniform3f")?;
            }
            Ok(())
        }

        pub fn set_uniform_matrix_3fv(
            &mut self,
            guest_prog_id: u32,
            name: &str,
            value: &[f32; 9],
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            let loc = self.uniform_loc(guest_prog_id, name)?;
            if loc >= 0 {
                self.clear_gl_errors();
                unsafe { (self.gl.uniform_matrix3fv)(loc, 1, 0, value.as_ptr()) };
                self.check_gl("glUniformMatrix3fv")?;
            }
            Ok(())
        }

        pub fn set_uniform_4f(
            &mut self,
            guest_prog_id: u32,
            name: &str,
            value: [f32; 4],
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            let loc = self.uniform_loc(guest_prog_id, name)?;
            if loc >= 0 {
                self.clear_gl_errors();
                unsafe { (self.gl.uniform_4f)(loc, value[0], value[1], value[2], value[3]) };
                self.check_gl("glUniform4f")?;
            }
            Ok(())
        }

        pub fn set_uniform_1iv(
            &mut self,
            guest_prog_id: u32,
            name: &str,
            values: &[i32],
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            let loc = self.uniform_loc(guest_prog_id, name)?;
            if loc >= 0 {
                self.clear_gl_errors();
                unsafe { (self.gl.uniform_1iv)(loc, values.len() as i32, values.as_ptr()) };
                self.check_gl("glUniform1iv")?;
            }
            Ok(())
        }

        pub fn set_uniform_2fv(
            &mut self,
            guest_prog_id: u32,
            name: &str,
            values: &[f32],
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            let loc = self.uniform_loc(guest_prog_id, name)?;
            if loc >= 0 {
                self.clear_gl_errors();
                unsafe { (self.gl.uniform_2fv)(loc, (values.len() / 2) as i32, values.as_ptr()) };
                self.check_gl("glUniform2fv")?;
            }
            Ok(())
        }

        pub fn set_uniform_4iv(
            &mut self,
            guest_prog_id: u32,
            name: &str,
            values: &[i32],
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            let loc = self.uniform_loc(guest_prog_id, name)?;
            if loc >= 0 {
                self.clear_gl_errors();
                unsafe { (self.gl.uniform_4iv)(loc, (values.len() / 4) as i32, values.as_ptr()) };
                self.check_gl("glUniform4iv")?;
            }
            Ok(())
        }

        pub fn copy_buffer_sub_data(
            &mut self,
            read_target: BufferTarget,
            write_target: BufferTarget,
            read_offset: usize,
            write_offset: usize,
            size: usize,
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe {
                (self.gl.copy_buffer_sub_data)(
                    read_target.to_gl(),
                    write_target.to_gl(),
                    read_offset as isize,
                    write_offset as isize,
                    size as isize,
                );
            }
            self.check_gl("glCopyBufferSubData")
        }

        pub fn read_buffer_bytes(
            &self,
            guest_buf_id: u32,
            target: BufferTarget,
            offset: usize,
            byte_len: usize,
        ) -> Result<Vec<u8>, GlesError> {
            let obj = *self
                .buffer_map
                .get(&guest_buf_id)
                .ok_or(GlesError::InvalidBuffer(guest_buf_id))?;
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            let mut out = vec![0u8; byte_len];
            unsafe {
                (self.gl.finish)();
                (self.gl.bind_buffer)(target.to_gl(), obj);
                let ptr = (self.gl.map_buffer_range)(
                    target.to_gl(),
                    offset as isize,
                    byte_len as isize,
                    GL_MAP_READ_BIT,
                );
                if ptr.is_null() {
                    let err = (self.gl.get_error)();
                    return Err(GlesError::AngleError {
                        operation: "glMapBufferRange",
                        code: err as i32,
                    });
                }
                ptr::copy_nonoverlapping(ptr.cast::<u8>(), out.as_mut_ptr(), byte_len);
                (self.gl.unmap_buffer)(target.to_gl());
            }
            self.check_gl("glMapBufferRange/glUnmapBuffer")?;
            Ok(out)
        }

        pub fn read_pixels_to_pbo(
            &mut self,
            guest_pbo_id: u32,
            width: u32,
            height: u32,
            offset: usize,
        ) -> Result<(), GlesError> {
            let obj = *self
                .buffer_map
                .get(&guest_pbo_id)
                .ok_or(GlesError::InvalidBuffer(guest_pbo_id))?;
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe {
                (self.gl.finish)();
                (self.gl.pixel_storei)(GL_PACK_ALIGNMENT, 1);
                (self.gl.bind_buffer)(GL_PIXEL_PACK_BUFFER, obj);
                (self.gl.read_pixels)(
                    0,
                    0,
                    width as i32,
                    height as i32,
                    GL_RGBA,
                    GL_UNSIGNED_BYTE,
                    offset as *mut c_void,
                );
                (self.gl.bind_buffer)(GL_PIXEL_PACK_BUFFER, 0);
            }
            self.check_gl("glReadPixels(PBO)")
        }

        pub fn upload_texture_from_pbo_for_id(
            &mut self,
            guest_tex_id: u32,
            guest_pbo_id: u32,
            width: u32,
            height: u32,
            offset: usize,
            params: TextureParams,
        ) -> Result<(), GlesError> {
            let pbo_obj = *self
                .buffer_map
                .get(&guest_pbo_id)
                .ok_or(GlesError::InvalidBuffer(guest_pbo_id))?;
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            let mut tex_obj = 0u32;
            unsafe {
                (self.gl.gen_textures)(1, &mut tex_obj);
                (self.gl.bind_texture)(GL_TEXTURE_2D, tex_obj);
                (self.gl.pixel_storei)(GL_UNPACK_ALIGNMENT, 1);
                (self.gl.bind_buffer)(GL_PIXEL_UNPACK_BUFFER, pbo_obj);
                (self.gl.tex_image_2d)(
                    GL_TEXTURE_2D,
                    0,
                    GL_RGBA as i32,
                    width as i32,
                    height as i32,
                    0,
                    GL_RGBA,
                    GL_UNSIGNED_BYTE,
                    offset as *const c_void,
                );
                (self.gl.bind_buffer)(GL_PIXEL_UNPACK_BUFFER, 0);
                (self.gl.tex_parameteri)(
                    GL_TEXTURE_2D,
                    GL_TEXTURE_MIN_FILTER,
                    params.min_filter as i32,
                );
                (self.gl.tex_parameteri)(
                    GL_TEXTURE_2D,
                    GL_TEXTURE_MAG_FILTER,
                    params.mag_filter as i32,
                );
                (self.gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, params.wrap_s as i32);
                (self.gl.tex_parameteri)(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, params.wrap_t as i32);
            }
            let res = self.check_gl("glTexImage2D(PBO)");
            if res.is_ok() {
                self.texture_map.insert(guest_tex_id, tex_obj);
            } else if tex_obj != 0 {
                unsafe { (self.gl.delete_textures)(1, &tex_obj) };
            }
            res
        }

        pub fn set_uniform_mat4fv(
            &mut self,
            guest_prog_id: u32,
            name: &str,
            value: &[f32; 16],
        ) -> Result<(), GlesError> {
            self.set_uniform_mat4fv_transpose(guest_prog_id, name, value, false)
        }

        pub fn set_uniform_1ui(
            &mut self,
            guest_prog_id: u32,
            name: &str,
            value: u32,
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            let loc = self.uniform_loc(guest_prog_id, name)?;
            if loc >= 0 {
                self.clear_gl_errors();
                unsafe { (self.gl.uniform_1ui)(loc, value) };
                self.check_gl("glUniform1ui")?;
            }
            Ok(())
        }

        pub fn set_uniform_mat2fv(
            &mut self,
            guest_prog_id: u32,
            name: &str,
            value: &[f32; 4],
            transpose: bool,
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            let loc = self.uniform_loc(guest_prog_id, name)?;
            if loc >= 0 {
                self.clear_gl_errors();
                unsafe { (self.gl.uniform_matrix2fv)(loc, 1, u8::from(transpose), value.as_ptr()) };
                self.check_gl("glUniformMatrix2fv")?;
            }
            Ok(())
        }

        pub fn set_uniform_mat4fv_transpose(
            &mut self,
            guest_prog_id: u32,
            name: &str,
            value: &[f32; 16],
            transpose: bool,
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            let loc = self.uniform_loc(guest_prog_id, name)?;
            if loc >= 0 {
                self.clear_gl_errors();
                unsafe { (self.gl.uniform_matrix4fv)(loc, 1, u8::from(transpose), value.as_ptr()) };
                self.check_gl("glUniformMatrix4fv")?;
            }
            Ok(())
        }

        pub fn draw_arrays(
            &mut self,
            mode: DrawMode,
            first: u32,
            count: u32,
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe {
                (self.gl.bind_vertex_array)(self.vao);
                (self.gl.draw_arrays)(mode.to_gl(), first as i32, count as i32);
            }
            self.check_gl("glDrawArrays")
        }

        pub fn draw_elements(
            &mut self,
            mode: DrawMode,
            count: u32,
            index_type: IndexType,
            byte_offset: usize,
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe {
                (self.gl.bind_vertex_array)(self.vao);
                (self.gl.draw_elements)(
                    mode.to_gl(),
                    count as i32,
                    index_type.to_gl(),
                    byte_offset as *const c_void,
                );
            }
            self.check_gl("glDrawElements")
        }

        pub fn create_framebuffer_for_id(&mut self, guest_id: u32) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            let mut obj = 0u32;
            unsafe { (self.gl.gen_framebuffers)(1, &mut obj) };
            self.check_gl("glGenFramebuffers")?;
            if obj == 0 {
                return Err(GlesError::AngleError {
                    operation: "glGenFramebuffers",
                    code: EGL_SUCCESS,
                });
            }
            self.framebuffer_map.insert(guest_id, obj);
            Ok(())
        }

        pub fn bind_framebuffer_target_for_id(
            &mut self,
            target: FramebufferTarget,
            guest_id: Option<u32>,
        ) -> Result<(), GlesError> {
            let obj = match guest_id {
                Some(id) => *self
                    .framebuffer_map
                    .get(&id)
                    .ok_or(GlesError::InvalidFramebuffer(id))?,
                None => 0,
            };
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe { (self.gl.bind_framebuffer)(target.to_gl(), obj) };
            self.check_gl("glBindFramebuffer")
        }

        pub fn buffer_sub_data_for_id(
            &mut self,
            guest_id: u32,
            target: BufferTarget,
            offset: usize,
            bytes: &[u8],
        ) -> Result<(), GlesError> {
            let obj = *self
                .buffer_map
                .get(&guest_id)
                .ok_or(GlesError::InvalidBuffer(guest_id))?;
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe {
                (self.gl.bind_buffer)(target.to_gl(), obj);
                (self.gl.buffer_sub_data)(
                    target.to_gl(),
                    offset as isize,
                    bytes.len() as isize,
                    bytes.as_ptr().cast(),
                );
            }
            self.check_gl("glBufferSubData")
        }

        pub fn generate_mipmap_for_id(&mut self, guest_id: u32) -> Result<(), GlesError> {
            let obj = *self
                .texture_map
                .get(&guest_id)
                .ok_or(GlesError::InvalidTexture(guest_id))?;
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe {
                (self.gl.bind_texture)(GL_TEXTURE_2D, obj);
                (self.gl.generate_mipmap)(GL_TEXTURE_2D);
            }
            self.check_gl("glGenerateMipmap")
        }

        #[allow(clippy::too_many_arguments)]
        pub fn blit_framebuffer(
            &mut self,
            src_x0: u32,
            src_y0: u32,
            src_x1: u32,
            src_y1: u32,
            dst_x0: u32,
            dst_y0: u32,
            dst_x1: u32,
            dst_y1: u32,
            filter: TextureFilter,
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe {
                (self.gl.blit_framebuffer)(
                    src_x0 as i32,
                    src_y0 as i32,
                    src_x1 as i32,
                    src_y1 as i32,
                    dst_x0 as i32,
                    dst_y0 as i32,
                    dst_x1 as i32,
                    dst_y1 as i32,
                    GL_COLOR_BUFFER_BIT,
                    filter as u32,
                );
            }
            self.check_gl("glBlitFramebuffer")
        }

        pub fn bind_framebuffer_for_id(&mut self, guest_id: Option<u32>) -> Result<(), GlesError> {
            self.bind_framebuffer_target_for_id(FramebufferTarget::Both, guest_id)
        }

        pub fn delete_framebuffer_for_id(&mut self, guest_id: u32) {
            if let Some(obj) = self.framebuffer_map.remove(&guest_id)
                && let Ok(_guard) = self.acquire_current()
            {
                unsafe { (self.gl.delete_framebuffers)(1, &obj) };
            }
        }

        pub fn framebuffer_texture_2d(
            &mut self,
            guest_tex_id: Option<u32>,
        ) -> Result<(), GlesError> {
            self.framebuffer_texture_2d_attachment(FramebufferAttachment::Color0, guest_tex_id)
        }

        pub fn framebuffer_texture_2d_attachment(
            &mut self,
            attachment: FramebufferAttachment,
            guest_tex_id: Option<u32>,
        ) -> Result<(), GlesError> {
            let obj = match guest_tex_id {
                Some(id) => *self
                    .texture_map
                    .get(&id)
                    .ok_or(GlesError::InvalidTexture(id))?,
                None => 0,
            };
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe {
                (self.gl.framebuffer_texture_2d)(
                    GL_FRAMEBUFFER,
                    attachment.to_gl(),
                    GL_TEXTURE_2D,
                    obj,
                    0,
                );
            }
            self.check_gl("glFramebufferTexture2D")
        }

        pub fn check_framebuffer_status(&self) -> Result<FramebufferStatus, GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            let status = unsafe { (self.gl.check_framebuffer_status)(GL_FRAMEBUFFER) };
            self.check_gl("glCheckFramebufferStatus")?;
            match status {
                0x8CD5 => Ok(FramebufferStatus::Complete),
                0x8CD7 => Ok(FramebufferStatus::IncompleteMissingAttachment),
                _ => Ok(FramebufferStatus::IncompleteAttachment),
            }
        }

        pub fn create_renderbuffer_for_id(&mut self, guest_id: u32) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            let mut obj = 0u32;
            unsafe { (self.gl.gen_renderbuffers)(1, &mut obj) };
            self.check_gl("glGenRenderbuffers")?;
            if obj == 0 {
                return Err(GlesError::AngleError {
                    operation: "glGenRenderbuffers",
                    code: EGL_SUCCESS,
                });
            }
            self.renderbuffer_map.insert(guest_id, obj);
            Ok(())
        }

        pub fn bind_renderbuffer_for_id(&mut self, guest_id: Option<u32>) -> Result<(), GlesError> {
            let obj = match guest_id {
                Some(id) => *self
                    .renderbuffer_map
                    .get(&id)
                    .ok_or(GlesError::InvalidRenderbuffer(id))?,
                None => 0,
            };
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe { (self.gl.bind_renderbuffer)(GL_RENDERBUFFER, obj) };
            self.check_gl("glBindRenderbuffer")
        }

        pub fn delete_renderbuffer_for_id(&mut self, guest_id: u32) {
            if let Some(obj) = self.renderbuffer_map.remove(&guest_id)
                && let Ok(_guard) = self.acquire_current()
            {
                unsafe { (self.gl.delete_renderbuffers)(1, &obj) };
            }
        }

        pub fn renderbuffer_storage(
            &mut self,
            format: RenderbufferFormat,
            width: u32,
            height: u32,
        ) -> Result<(), GlesError> {
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe {
                (self.gl.renderbuffer_storage)(
                    GL_RENDERBUFFER,
                    format.to_gl(),
                    width as i32,
                    height as i32,
                );
            }
            self.check_gl("glRenderbufferStorage")
        }

        pub fn framebuffer_renderbuffer(
            &mut self,
            attachment: FramebufferAttachment,
            guest_rbo_id: Option<u32>,
        ) -> Result<(), GlesError> {
            let obj = match guest_rbo_id {
                Some(id) => *self
                    .renderbuffer_map
                    .get(&id)
                    .ok_or(GlesError::InvalidRenderbuffer(id))?,
                None => 0,
            };
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            unsafe {
                (self.gl.framebuffer_renderbuffer)(
                    GL_FRAMEBUFFER,
                    attachment.to_gl(),
                    GL_RENDERBUFFER,
                    obj,
                );
            }
            self.check_gl("glFramebufferRenderbuffer")
        }

        pub fn read_pixels_rgba8_vec(&self, width: u32, height: u32) -> Result<Vec<u8>, GlesError> {
            validate_surface_dims(width, height)?;
            let _guard = self.acquire_current()?;
            self.clear_gl_errors();
            let mut pixels = vec![0u8; (width as usize) * (height as usize) * 4];
            unsafe {
                (self.gl.finish)();
                (self.gl.pixel_storei)(GL_PACK_ALIGNMENT, 1);
                (self.gl.read_pixels)(
                    0,
                    0,
                    width as i32,
                    height as i32,
                    GL_RGBA,
                    GL_UNSIGNED_BYTE,
                    pixels.as_mut_ptr().cast(),
                );
            }
            self.check_gl("glReadPixels")?;
            Ok(pixels)
        }
    }

    impl Drop for AngleBackend {
        fn drop(&mut self) {
            let mut active = lock_display_refcount();
            unsafe {
                (self.egl.make_current)(self.display, self.surface, self.surface, self.context);
                if self.vao != 0 {
                    (self.gl.bind_vertex_array)(0);
                    (self.gl.delete_vertex_arrays)(1, &self.vao);
                }
                for obj in self.framebuffer_map.values() {
                    (self.gl.delete_framebuffers)(1, obj);
                }
                for obj in self.renderbuffer_map.values() {
                    (self.gl.delete_renderbuffers)(1, obj);
                }
                for obj in self.buffer_map.values() {
                    (self.gl.delete_buffers)(1, obj);
                }
                for obj in self.texture_map.values() {
                    (self.gl.delete_textures)(1, obj);
                }
                for obj in self.program_map.values() {
                    (self.gl.delete_program)(*obj);
                }
                for obj in self.shader_map.values() {
                    (self.gl.delete_shader)(*obj);
                }
                for handle in self.sync_map.values() {
                    (self.gl.delete_sync)(*handle);
                }
                for obj in self.sampler_map.values() {
                    (self.gl.delete_samplers)(1, obj);
                }
                (self.egl.make_current)(
                    self.display,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                );
                if !self.context.is_null() {
                    (self.egl.destroy_context)(self.display, self.context);
                }
                if !self.surface.is_null() {
                    (self.egl.destroy_surface)(self.display, self.surface);
                    self.surface = ptr::null_mut();
                }
                // Destroy the HWND only after eglDestroySurface has released it.
                self.hidden_window = None;
                *active = active.saturating_sub(1);
                if *active == 0 && !self.display.is_null() {
                    (self.egl.terminate)(self.display);
                }
                (self.egl.release_thread)();
                FreeLibrary(self.gl_lib);
                FreeLibrary(self.egl_lib);
            }
        }
    }
}

#[cfg(not(all(target_os = "windows", target_arch = "x86_64")))]
mod angle_host {
    use super::*;

    pub struct AngleBackend;

    impl AngleBackend {
        pub fn load_default() -> Result<Self, GlesError> {
            Err(GlesError::UnsupportedHost(
                "ANGLE D3D11 backend requires Windows x86-64",
            ))
        }

        pub fn load_from_dir(_dir: &Path) -> Result<Self, GlesError> {
            Err(GlesError::UnsupportedHost(
                "ANGLE D3D11 backend requires Windows x86-64",
            ))
        }

        pub fn info(&self) -> &AngleProbeInfo {
            unreachable!()
        }

        pub fn create_pbuffer(&mut self, _w: u32, _h: u32) -> Result<(), GlesError> {
            Err(GlesError::UnsupportedHost("ANGLE unavailable"))
        }

        pub fn create_hidden_window_surface(&mut self, _w: u32, _h: u32) -> Result<(), GlesError> {
            Err(GlesError::UnsupportedHost("ANGLE unavailable"))
        }
        pub fn create_visible_window_surface(
            &mut self,
            _title: &str,
            _w: u32,
            _h: u32,
        ) -> Result<(u32, u32), GlesError> {
            Err(GlesError::UnsupportedHost("ANGLE unavailable"))
        }
        pub fn pump_window_events(
            &mut self,
            _queue: &mut InputEventQueue,
        ) -> Result<usize, GlesError> {
            Ok(0)
        }
        pub fn close_requested(&self) -> bool {
            false
        }
        pub fn is_window_surface(&self) -> bool {
            false
        }
        pub fn reset_close_requested(&mut self) {}
        pub fn take_window_pending_size(&mut self) -> Option<(u32, u32)> {
            None
        }
        pub fn resize_active_window_surface(
            &mut self,
            w: u32,
            h: u32,
        ) -> Result<(u32, u32), GlesError> {
            Ok((w, h))
        }
        pub fn post_window_message(
            &self,
            _msg: u32,
            _wparam: usize,
            _lparam: isize,
        ) -> Result<(), GlesError> {
            Err(GlesError::UnsupportedHost("ANGLE unavailable"))
        }

        pub fn swap_buffers(&mut self) -> Result<(), GlesError> {
            Err(GlesError::UnsupportedHost("ANGLE unavailable"))
        }

        pub fn window_is_hidden(&self) -> Option<bool> {
            None
        }

        pub fn swap_interval(&mut self, _interval: i32) -> Result<(), GlesError> {
            Err(GlesError::UnsupportedHost("ANGLE unavailable"))
        }

        pub fn viewport(&mut self, _x: u32, _y: u32, _w: u32, _h: u32) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn scissor(&mut self, _x: u32, _y: u32, _w: u32, _h: u32) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn set_scissor_test(&mut self, _enabled: bool) {}
        pub fn set_blend_enabled(&mut self, _enabled: bool) {}
        pub fn set_blend_func(&mut self, _src: BlendFactor, _dst: BlendFactor) {}
        pub fn blend_func_separate(
            &mut self,
            _sr: BlendFactor,
            _dr: BlendFactor,
            _sa: BlendFactor,
            _da: BlendFactor,
        ) {
        }
        pub fn set_cull_face_enabled(&mut self, _enabled: bool) {}
        pub fn cull_face(&mut self, _mode: CullMode) {}
        pub fn front_face(&mut self, _winding: FrontFace) {}
        pub fn vertex_attrib_divisor(&mut self, _loc: u32, _div: u32) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn draw_arrays_instanced(
            &mut self,
            _m: DrawMode,
            _f: u32,
            _c: u32,
            _i: u32,
        ) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn draw_elements_instanced(
            &mut self,
            _m: DrawMode,
            _c: u32,
            _t: IndexType,
            _o: usize,
            _i: u32,
        ) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn set_depth_test(&mut self, _enabled: bool) {}
        pub fn set_depth_mask(&mut self, _write: bool) {}
        pub fn set_depth_func(&mut self, _func: DepthFunc) {}
        pub fn depth_range_f(&mut self, _near: f32, _far: f32) {}
        pub fn polygon_offset(&mut self, _factor: f32, _units: f32) {}
        pub fn set_polygon_offset_fill(&mut self, _enabled: bool) {}
        pub fn set_stencil_test(&mut self, _enabled: bool) {}
        pub fn stencil_func(&mut self, _func: StencilFunc, _r: i32, _m: u32) {}
        pub fn stencil_op(&mut self, _sf: StencilOp, _df: StencilOp, _dp: StencilOp) {}
        pub fn stencil_mask(&mut self, _m: u32) {}
        pub fn clear_stencil(&mut self, _s: i32) {}
        pub fn set_color_mask(&mut self, _r: bool, _g: bool, _b: bool, _a: bool) {}
        pub fn clear_color(&mut self, _r: f32, _g: f32, _b: f32, _a: f32) {}
        pub fn clear_depth(&mut self, _depth: f32) {}
        pub fn clear(&mut self, _c: bool, _d: bool, _s: bool) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn get_error_code(&self) -> u32 {
            GL_NO_ERROR
        }
        pub fn get_integer_v(&self, _pname: GlesCap) -> Result<i32, GlesError> {
            Err(GlesError::UnsupportedHost("ANGLE unavailable"))
        }
        pub fn get_string(&self, _name: GlesStringName) -> Result<String, GlesError> {
            Err(GlesError::UnsupportedHost("ANGLE unavailable"))
        }
        pub fn bind_buffer_base(
            &mut self,
            _t: BufferTarget,
            _idx: u32,
            _b: Option<u32>,
        ) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn bind_buffer_range(
            &mut self,
            _t: BufferTarget,
            _idx: u32,
            _b: Option<u32>,
            _off: usize,
            _sz: usize,
        ) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn get_uniform_block_index(&self, _p: u32, _name: &str) -> Result<u32, GlesError> {
            Ok(GL_INVALID_INDEX)
        }
        pub fn uniform_block_binding(
            &mut self,
            _p: u32,
            _blk: u32,
            _bnd: u32,
        ) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn draw_buffers(&mut self, _bufs: &[u32]) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn clear_buffer_fv(
            &mut self,
            _buf: u32,
            _db: i32,
            _vals: &[f32],
        ) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn compile_shader_for_id(
            &mut self,
            _id: u32,
            _k: ShaderKind,
            _s: &str,
        ) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn delete_shader_for_id(&mut self, _id: u32) {}

        pub fn create_program_for_id(
            &mut self,
            _id: u32,
            _vs: u32,
            _fs: u32,
        ) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn delete_program_for_id(&mut self, _id: u32) {}
        pub fn use_program_for_id(&mut self, _id: u32) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn upload_buffer_for_id(
            &mut self,
            _id: u32,
            _t: BufferTarget,
            _b: &[u8],
        ) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn delete_buffer_for_id(&mut self, _id: u32) {}
        pub fn bind_buffer_for_id(
            &mut self,
            _t: BufferTarget,
            _id: Option<u32>,
        ) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn vertex_attrib_pointer(
            &mut self,
            _loc: u32,
            _size: u8,
            _stride: usize,
            _offset: usize,
        ) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn vertex_attrib_i_pointer(
            &mut self,
            _loc: u32,
            _size: u8,
            _ty: IntAttribType,
            _stride: usize,
            _offset: usize,
        ) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn tex_storage_2d_for_id(
            &mut self,
            _id: u32,
            _levels: u32,
            _fmt: TextureStorageFormat,
            _w: u32,
            _h: u32,
            _p: TextureParams,
        ) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn fence_sync_for_id(&mut self, _id: u32) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn client_wait_sync(
            &mut self,
            _id: u32,
            _flags: u32,
            _timeout_ns: u64,
        ) -> Result<SyncStatus, GlesError> {
            Ok(SyncStatus::AlreadySignaled)
        }
        pub fn delete_sync_for_id(&mut self, _id: u32) {}
        pub fn gen_sampler_for_id(&mut self, _id: u32) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn delete_sampler_for_id(&mut self, _id: u32) {}
        pub fn bind_sampler(&mut self, _unit: u32, _id: Option<u32>) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn sampler_parameter_i(
            &mut self,
            _id: u32,
            _pname: u32,
            _val: i32,
        ) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn tex_parameter_f_for_id(
            &mut self,
            _id: u32,
            _pname: u32,
            _val: f32,
        ) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn pixel_store_i(&mut self, _pname: u32, _param: i32) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn get_string_i(&self, _name: u32, _index: u32) -> Result<String, GlesError> {
            Err(GlesError::UnsupportedHost("ANGLE unavailable"))
        }
        pub fn get_config_attrib(&self, _attr: u32) -> Result<i32, GlesError> {
            Err(GlesError::UnsupportedHost("ANGLE unavailable"))
        }
        pub fn bind_attrib_location(
            &mut self,
            _p: u32,
            _idx: u32,
            _name: &str,
        ) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn get_active_uniform(
            &self,
            _p: u32,
            _idx: u32,
        ) -> Result<ActiveUniformInfo, GlesError> {
            Err(GlesError::UnsupportedHost("ANGLE unavailable"))
        }
        pub fn get_uniform_location(&self, _p: u32, _name: &str) -> Result<i32, GlesError> {
            Ok(-1)
        }
        pub fn release_shader_compiler(&mut self) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn tex_parameter_fv_for_id(
            &mut self,
            _id: u32,
            _pname: u32,
            _vals: &[f32],
        ) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn compressed_tex_image_2d_for_id(
            &mut self,
            _id: u32,
            _level: i32,
            _fmt: u32,
            _w: u32,
            _h: u32,
            _bytes: &[u8],
        ) -> Result<(), GlesError> {
            Err(GlesError::UnsupportedHost("ANGLE unavailable"))
        }
        #[allow(clippy::too_many_arguments)]
        pub fn compressed_tex_sub_image_2d_for_id(
            &mut self,
            _id: u32,
            _level: i32,
            _xo: u32,
            _yo: u32,
            _w: u32,
            _h: u32,
            _fmt: u32,
            _bytes: &[u8],
        ) -> Result<(), GlesError> {
            Err(GlesError::UnsupportedHost("ANGLE unavailable"))
        }
        #[allow(clippy::too_many_arguments)]
        pub fn copy_tex_sub_image_2d_for_id(
            &mut self,
            _id: u32,
            _level: i32,
            _xo: u32,
            _yo: u32,
            _x: u32,
            _y: u32,
            _w: u32,
            _h: u32,
        ) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn read_buffer(&mut self, _mode: u32) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn enable_vertex_attrib_array(
            &mut self,
            _loc: u32,
            _enabled: bool,
        ) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn upload_texture_for_id(
            &mut self,
            _id: u32,
            _w: u32,
            _h: u32,
            _rgba: &[u8],
            _p: TextureParams,
        ) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn upload_depth_texture_for_id(
            &mut self,
            _id: u32,
            _w: u32,
            _h: u32,
            _depth24: bool,
            _p: TextureParams,
        ) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn tex_sub_image_for_id(
            &mut self,
            _id: u32,
            _x: u32,
            _y: u32,
            _w: u32,
            _h: u32,
            _rgba: &[u8],
        ) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn set_texture_params_for_id(
            &mut self,
            _id: u32,
            _p: TextureParams,
        ) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn delete_texture_for_id(&mut self, _id: u32) {}
        pub fn active_texture(&mut self, _unit: u32) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn bind_texture_for_id(&mut self, _id: Option<u32>) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn set_uniform_1i(&mut self, _p: u32, _n: &str, _v: i32) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn set_uniform_1f(&mut self, _p: u32, _n: &str, _v: f32) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn set_uniform_2f(&mut self, _p: u32, _n: &str, _v: [f32; 2]) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn set_uniform_3f(&mut self, _p: u32, _n: &str, _v: [f32; 3]) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn set_uniform_matrix_3fv(
            &mut self,
            _p: u32,
            _n: &str,
            _v: &[f32; 9],
        ) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn set_uniform_4f(&mut self, _p: u32, _n: &str, _v: [f32; 4]) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn set_uniform_1iv(&mut self, _p: u32, _n: &str, _v: &[i32]) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn set_uniform_2fv(&mut self, _p: u32, _n: &str, _v: &[f32]) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn set_uniform_4iv(&mut self, _p: u32, _n: &str, _v: &[i32]) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn copy_buffer_sub_data(
            &mut self,
            _rt: BufferTarget,
            _wt: BufferTarget,
            _ro: usize,
            _wo: usize,
            _sz: usize,
        ) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn read_buffer_bytes(
            &self,
            _b: u32,
            _t: BufferTarget,
            _o: usize,
            _sz: usize,
        ) -> Result<Vec<u8>, GlesError> {
            Err(GlesError::UnsupportedHost("ANGLE unavailable"))
        }
        pub fn read_pixels_to_pbo(
            &mut self,
            _pbo: u32,
            _w: u32,
            _h: u32,
            _o: usize,
        ) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn upload_texture_from_pbo_for_id(
            &mut self,
            _tid: u32,
            _pbo: u32,
            _w: u32,
            _h: u32,
            _o: usize,
            _p: TextureParams,
        ) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn set_uniform_mat4fv(
            &mut self,
            _p: u32,
            _n: &str,
            _v: &[f32; 16],
        ) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn set_uniform_1ui(&mut self, _p: u32, _n: &str, _v: u32) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn set_uniform_mat2fv(
            &mut self,
            _p: u32,
            _n: &str,
            _v: &[f32; 4],
            _t: bool,
        ) -> Result<(), GlesError> {
            Ok(())
        }
        pub fn set_uniform_mat4fv_transpose(
            &mut self,
            _p: u32,
            _n: &str,
            _v: &[f32; 16],
            _t: bool,
        ) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn draw_arrays(&mut self, _m: DrawMode, _f: u32, _c: u32) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn draw_elements(
            &mut self,
            _m: DrawMode,
            _c: u32,
            _t: IndexType,
            _o: usize,
        ) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn create_framebuffer_for_id(&mut self, _id: u32) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn bind_framebuffer_for_id(&mut self, _id: Option<u32>) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn bind_framebuffer_target_for_id(
            &mut self,
            _t: FramebufferTarget,
            _id: Option<u32>,
        ) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn buffer_sub_data_for_id(
            &mut self,
            _id: u32,
            _t: BufferTarget,
            _o: usize,
            _b: &[u8],
        ) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn generate_mipmap_for_id(&mut self, _id: u32) -> Result<(), GlesError> {
            Ok(())
        }

        #[allow(clippy::too_many_arguments)]
        pub fn blit_framebuffer(
            &mut self,
            _sx0: u32,
            _sy0: u32,
            _sx1: u32,
            _sy1: u32,
            _dx0: u32,
            _dy0: u32,
            _dx1: u32,
            _dy1: u32,
            _f: TextureFilter,
        ) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn delete_framebuffer_for_id(&mut self, _id: u32) {}

        pub fn framebuffer_texture_2d(&mut self, _id: Option<u32>) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn framebuffer_texture_2d_attachment(
            &mut self,
            _a: FramebufferAttachment,
            _id: Option<u32>,
        ) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn check_framebuffer_status(&self) -> Result<FramebufferStatus, GlesError> {
            Ok(FramebufferStatus::Complete)
        }

        pub fn create_renderbuffer_for_id(&mut self, _id: u32) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn bind_renderbuffer_for_id(&mut self, _id: Option<u32>) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn delete_renderbuffer_for_id(&mut self, _id: u32) {}

        pub fn renderbuffer_storage(
            &mut self,
            _f: RenderbufferFormat,
            _w: u32,
            _h: u32,
        ) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn framebuffer_renderbuffer(
            &mut self,
            _a: FramebufferAttachment,
            _id: Option<u32>,
        ) -> Result<(), GlesError> {
            Ok(())
        }

        pub fn read_pixels_rgba8_vec(&self, _w: u32, _h: u32) -> Result<Vec<u8>, GlesError> {
            Err(GlesError::UnsupportedHost("ANGLE unavailable"))
        }
    }
}

pub use angle_host::AngleBackend;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_mem::{Access, Perms};

    const READBACK_TEST_ADDR: u64 = 0x3_0000;
    const READBACK_TEST_SENTINEL: [u8; 64] = [0xa5; 64];

    fn create_split_readback_targets(
        draw: (u32, u32),
        read: (u32, u32),
        source: &[u8],
    ) -> (GuestGlesContext, GuestMemory, u32) {
        let mut gl = GuestGlesContext::new();
        assert_eq!(gl.backend_kind(), RenderBackendKind::Software);
        gl.create_surface(draw.0, draw.1).unwrap();
        gl.clear_color(0.0, 0.0, 1.0, 1.0);
        gl.clear().unwrap();

        let mut mem = GuestMemory::new();
        mem.map(0x1_0000, source.len(), Perms::READ, source)
            .unwrap();
        mem.map(
            READBACK_TEST_ADDR,
            READBACK_TEST_SENTINEL.len(),
            Perms::READ_WRITE,
            &READBACK_TEST_SENTINEL,
        )
        .unwrap();
        let texture = gl
            .upload_texture_rgba8(&mem, 0x1_0000, read.0, read.1)
            .unwrap();
        let fbo = gl.create_framebuffer().unwrap();
        gl.bind_framebuffer_target(FramebufferTarget::Draw, Some(fbo))
            .unwrap();
        gl.framebuffer_texture_2d(Some(texture)).unwrap();
        gl.bind_framebuffer_target(FramebufferTarget::Draw, None)
            .unwrap();
        gl.bind_framebuffer_target(FramebufferTarget::Read, Some(fbo))
            .unwrap();
        (gl, mem, fbo)
    }

    #[test]
    fn software_typed_read_pixels_uses_read_binding_when_sizes_match() {
        // Distinct texels distinguish the offscreen target and preserve its row order.
        let source = [
            255, 0, 0, 255, 0, 255, 0, 255, 255, 255, 0, 255, 12, 34, 56, 128,
        ];
        let default = [0, 0, 255, 255].repeat(4);
        let (mut gl, mut mem, fbo) = create_split_readback_targets((2, 2), (2, 2), &source);
        for (draw, read, host_pixels, typed_pixels) in [
            (None, Some(fbo), default.as_slice(), source.as_slice()),
            (Some(fbo), None, source.as_slice(), default.as_slice()),
            (Some(fbo), Some(fbo), source.as_slice(), source.as_slice()),
            (None, None, default.as_slice(), default.as_slice()),
        ] {
            gl.bind_framebuffer_target(FramebufferTarget::Draw, draw)
                .unwrap();
            gl.bind_framebuffer_target(FramebufferTarget::Read, read)
                .unwrap();
            let mut out = [0; 16];
            gl.read_pixels_rgba8(&mut mem, READBACK_TEST_ADDR, 2, 2)
                .unwrap();
            mem.read(READBACK_TEST_ADDR, &mut out).unwrap();
            assert_eq!(out, host_pixels);

            let result = gl.dispatch_command(
                &mut mem,
                &GlesCommand::ReadPixelsRgba8 {
                    dst_addr: READBACK_TEST_ADDR,
                    width: 2,
                    height: 2,
                },
            );
            assert!(matches!(result, Ok(GlesCommandResult::Unit)));
            mem.read(READBACK_TEST_ADDR, &mut out).unwrap();
            assert_eq!(out, typed_pixels);
            assert_eq!(
                (gl.bound_framebuffer, gl.bound_read_framebuffer),
                (draw, read)
            );
        }
    }

    #[test]
    fn software_typed_read_pixels_validates_read_dimensions_before_writing() {
        let source = [
            1, 2, 3, 255, 11, 12, 13, 255, 21, 22, 23, 255, 31, 32, 33, 255, 41, 42, 43, 255, 51,
            52, 53, 128,
        ];
        let (mut gl, mut mem, fbo) = create_split_readback_targets((4, 2), (2, 3), &source);
        let dst = READBACK_TEST_ADDR + 4;
        let mut out = [0; 64];
        let mut read = |gl: &mut GuestGlesContext, width, height| {
            mem.write(READBACK_TEST_ADDR, &READBACK_TEST_SENTINEL)
                .unwrap();
            let result = gl.dispatch_command(
                &mut mem,
                &GlesCommand::ReadPixelsRgba8 {
                    dst_addr: dst,
                    width,
                    height,
                },
            );
            mem.read(READBACK_TEST_ADDR, &mut out).unwrap();
            (result, out)
        };
        let (rejected, raw) = read(&mut gl, 4, 2);
        assert!(
            matches!(
                rejected,
                Err(GlesError::InvalidDimensions {
                    width: 4,
                    height: 2
                })
            ) && raw == READBACK_TEST_SENTINEL,
            "request using DRAW dimensions returned {rejected:?}, guard unchanged: {}",
            raw == READBACK_TEST_SENTINEL,
        );
        let (accepted, raw) = read(&mut gl, 2, 3);
        assert!(matches!(accepted, Ok(GlesCommandResult::Unit)));
        let mut expected = READBACK_TEST_SENTINEL;
        expected[4..4 + source.len()].copy_from_slice(&source);
        assert_eq!(raw, expected);
        assert_eq!(
            (gl.bound_framebuffer, gl.bound_read_framebuffer),
            (None, Some(fbo))
        );

        let incomplete = gl.create_framebuffer().unwrap();
        gl.bind_framebuffer_target(FramebufferTarget::Read, Some(incomplete))
            .unwrap();
        let (rejected, raw) = read(&mut gl, 2, 3);
        assert!(matches!(
            rejected,
            Err(GlesError::FramebufferIncomplete(
                FramebufferStatus::IncompleteMissingAttachment
            ))
        ));
        assert_eq!(raw, READBACK_TEST_SENTINEL);
        assert_eq!(
            (gl.bound_framebuffer, gl.bound_read_framebuffer),
            (None, Some(incomplete))
        );
    }

    fn read_blit_pixels(
        gl: &GuestGlesContext,
        mem: &mut GuestMemory,
        width: u32,
        height: u32,
    ) -> Vec<u8> {
        let mut pixels = vec![0; (width * height * 4) as usize];
        gl.read_pixels_rgba8(mem, 0x3_0000, width, height).unwrap();
        mem.read(0x3_0000, &mut pixels).unwrap();
        pixels
    }

    fn setup_blit_source(
        source: &[u8],
        width: u32,
        height: u32,
    ) -> (GuestGlesContext, GuestMemory, u32) {
        let mut gl = GuestGlesContext::new();
        assert_eq!(gl.backend_kind(), RenderBackendKind::Software);
        gl.create_surface(7, 4).unwrap();
        let mut mem = GuestMemory::new();
        mem.map(0x1_0000, source.len(), Perms::READ, source)
            .unwrap();
        mem.map(0x3_0000, 7 * 4 * 4, Perms::READ_WRITE, &[])
            .unwrap();
        let tex = gl
            .upload_texture_rgba8(&mem, 0x1_0000, width, height)
            .unwrap();
        let fbo = gl.create_framebuffer().unwrap();
        gl.bind_framebuffer_target(FramebufferTarget::Draw, Some(fbo))
            .unwrap();
        gl.framebuffer_texture_2d(Some(tex)).unwrap();
        assert_eq!(read_blit_pixels(&gl, &mut mem, width, height), source);
        gl.bind_framebuffer_target(FramebufferTarget::Draw, None)
            .unwrap();
        gl.bind_framebuffer_target(FramebufferTarget::Read, Some(fbo))
            .unwrap();
        gl.clear_color(0.0, 0.0, 0.0, 1.0);
        (gl, mem, fbo)
    }

    #[test]
    fn scaled_nearest_blit_honors_scissor_and_keeps_original_coordinates() {
        let labels_to_rgba = |labels: &[u8]| {
            labels
                .iter()
                .flat_map(|&label| {
                    let v = if label == b'#' { 0 } else { label - b'A' + 1 };
                    [v, v, v, 255]
                })
                .collect::<Vec<_>>()
        };
        let source = labels_to_rgba(b"ABCDEF");
        let (mut gl, mut mem, fbo) = setup_blit_source(&source, 3, 2);
        let black = [0, 0, 0, 255].repeat(28);
        // Whole bottom-up destination, with # standing for an untouched pixel.
        for ((x, y, width, height), enabled, expected) in [
            ((2, 1, 2, 2), false, b"#AABBCC#AABBCC#DDEEFF#DDEEFF"),
            ((2, 1, 2, 2), true, b"#########AB#####DE##########"),
            ((0, 0, 1, 4), true, b"############################"),
        ] {
            gl.set_scissor_test(false);
            gl.clear().unwrap();
            assert_eq!(read_blit_pixels(&gl, &mut mem, 7, 4), black);
            gl.scissor(x, y, width, height).unwrap();
            gl.set_scissor_test(enabled);
            let result = gl.dispatch_command(
                &mut mem,
                &GlesCommand::BlitFramebuffer {
                    src_x0: 0,
                    src_y0: 0,
                    src_x1: 3,
                    src_y1: 2,
                    dst_x0: 1,
                    dst_y0: 0,
                    dst_x1: 7,
                    dst_y1: 4,
                    filter: TextureFilter::Nearest,
                },
            );
            assert!(matches!(result, Ok(GlesCommandResult::Unit)));
            assert_eq!(
                read_blit_pixels(&gl, &mut mem, 7, 4),
                labels_to_rgba(expected)
            );
        }
        gl.bind_framebuffer_target(FramebufferTarget::Draw, Some(fbo))
            .unwrap();
        assert_eq!(read_blit_pixels(&gl, &mut mem, 3, 2), source);
    }

    #[test]
    fn scaled_linear_blit_honors_scissor_without_remapping_source() {
        let source = [
            0, 0, 40, 80, 100, 0, 40, 160, 0, 120, 40, 80, 100, 120, 40, 160,
        ];
        let (mut gl, mut mem, fbo) = setup_blit_source(&source, 2, 2);
        gl.clear().unwrap();
        gl.scissor(2, 1, 2, 2).unwrap();
        gl.set_scissor_test(true);
        gl.blit_framebuffer(0, 0, 2, 2, 1, 0, 5, 4, TextureFilter::Linear)
            .unwrap();

        // The inner 2×2 centers reach 1/4 and 3/4 between source centers.
        // These are the original 4×4 transform's weights, not a clipped re-map.
        let mut expected = [0, 0, 0, 255].repeat(28);
        for (x, y, pixel) in [
            (2, 1, [25, 30, 40, 100]),
            (3, 1, [75, 30, 40, 140]),
            (2, 2, [25, 90, 40, 100]),
            (3, 2, [75, 90, 40, 140]),
        ] {
            let offset = 4 * (y * 7 + x);
            expected[offset..offset + 4].copy_from_slice(&pixel);
        }
        assert_eq!(read_blit_pixels(&gl, &mut mem, 7, 4), expected);
        gl.bind_framebuffer_target(FramebufferTarget::Draw, Some(fbo))
            .unwrap();
        assert_eq!(read_blit_pixels(&gl, &mut mem, 2, 2), source);
    }

    #[test]
    fn stroke_rect_and_ui_box_composite_each_outline_pixel_once() {
        let coverage = [*b"......", *b".####.", *b".#..#.", *b".####.", *b"......"];
        let background = [0, 0, 0, 255];
        for alpha in [0, 255, 128] {
            let border = [255, 255, 255, alpha];
            let expected: Vec<_> = coverage
                .iter()
                .flatten()
                .flat_map(|&cell| {
                    if cell == b'#' {
                        [alpha, alpha, alpha, 255]
                    } else {
                        background
                    }
                })
                .collect();

            let mut direct = background.repeat(30);
            stroke_rect_rgba8(&mut direct, 6, 5, 1, 1, 4, 3, 1, border);
            let mut boxed = vec![0; 120];
            let view = UiBox {
                x: 1,
                y: 1,
                w: 4,
                h: 3,
                bg_rgba: background,
                border_rgba: border,
                label: String::new(),
                text_rgba: background,
            };
            render_ui_boxes_rgba8(&mut boxed, 6, 5, background, &[view]);
            assert_eq!(direct, boxed, "outline differs across APIs, alpha={alpha}");
            for (i, (actual, expected)) in direct
                .chunks_exact(4)
                .zip(expected.chunks_exact(4))
                .enumerate()
            {
                assert_eq!(
                    actual,
                    expected,
                    "alpha={alpha}, pixel ({}, {})",
                    i % 6,
                    i / 6
                );
            }
        }
    }

    #[test]
    fn stroke_rect_clips_and_covers_thick_and_single_pixel_outlines_once() {
        let empty = [*b"......"; 5];
        let cases = [
            (
                (2, 3, 1, 1, 1),
                [*b"......", *b"......", *b"......", *b"..#...", *b"......"],
            ),
            (
                (1, 1, 4, 3, 2),
                [*b"......", *b".####.", *b".####.", *b".####.", *b"......"],
            ),
            (
                (2, 0, 3, 5, 2),
                [*b"..###.", *b"..###.", *b"..###.", *b"..###.", *b"..###."],
            ),
            (
                (-1, -1, 4, 4, 1),
                [*b"..#...", *b"..#...", *b"###...", *b"......", *b"......"],
            ),
            (
                (-1, 3, 4, 4, 1),
                [*b"......", *b"......", *b"......", *b"###...", *b"..#..."],
            ),
            ((-9, 0, 4, 3, 1), empty),
            ((1, 1, 4, 3, 0), empty),
        ];
        // Over transparent black, the existing blend yields 128 for all four
        // channels. Opaque coverage and untouched trailing bytes are controls.
        let tail = [0xa5, 0x7b, 0x39];
        for ((x, y, w, h, thickness), coverage) in cases {
            for alpha in [255, 128] {
                let mut actual = vec![0; 120];
                actual.extend_from_slice(&tail);
                stroke_rect_rgba8(
                    &mut actual,
                    6,
                    5,
                    x,
                    y,
                    w,
                    h,
                    thickness,
                    [255, 255, 255, alpha],
                );
                for (i, (pixel, &cell)) in actual[..120]
                    .chunks_exact(4)
                    .zip(coverage.iter().flatten())
                    .enumerate()
                {
                    let expected = if cell == b'#' { [alpha; 4] } else { [0; 4] };
                    assert_eq!(
                        pixel,
                        expected,
                        "rect=({x}, {y}, {w}, {h}), thickness={thickness}, alpha={alpha}, pixel=({}, {})",
                        i % 6,
                        i / 6
                    );
                }
                assert_eq!(&actual[120..], &tail);
            }
        }
    }

    #[test]
    fn ui_boxes_clear_replaces_reused_and_fresh_pixels() {
        const W: u32 = 4;
        const H: u32 = 3;
        const ACTIVE: usize = (W * H * 4) as usize;
        let tail = [0xa5, 0x5a, 0xc3, 0x8d, 0x11];
        let mut blank = [0; ACTIVE + 5];
        blank[ACTIVE..].copy_from_slice(&tail);
        let box_color = [190, 30, 40, 255];
        let chip = UiBox {
            x: 1,
            y: 1,
            w: 2,
            h: 2,
            bg_rgba: box_color,
            border_rgba: box_color,
            label: String::new(),
            text_rgba: [255; 4],
        };

        let first_frames = [[12, 34, 56, 255], [61, 71, 81, 255]].map(|background| {
            let mut frame = blank;
            render_ui_boxes_rgba8(&mut frame, W, H, background, std::slice::from_ref(&chip));
            assert_eq!(&frame[..4], &background);
            assert_eq!(&frame[20..24], &box_color);
            assert_eq!(&frame[ACTIVE..], &tail);
            frame
        });

        for clear in [
            [0, 0, 0, 0],
            [10, 20, 30, 128],
            [7, 11, 13, 0],
            [240, 123, 5, 255],
        ] {
            let mut fresh = blank;
            render_ui_boxes_rgba8(&mut fresh, W, H, clear, &[]);
            assert!(fresh[..ACTIVE].chunks_exact(4).all(|pixel| pixel == &clear));
            assert_eq!(&fresh[ACTIVE..], &tail);

            for mut reused in first_frames {
                for _ in 0..2 {
                    render_ui_boxes_rgba8(&mut reused, W, H, clear, &[]);
                    assert_eq!(reused, fresh, "clear {clear:?} kept previous-frame bytes");
                }
            }
        }
    }

    #[test]
    fn ui_boxes_clear_respects_short_storage_and_layer_blending() {
        let mut short = [0xa5; 10];
        let clear = [10, 20, 30, 128];
        render_ui_boxes_rgba8(&mut short, 2, 2, clear, &[]);
        assert_eq!(short, [10, 20, 30, 128, 10, 20, 30, 128, 0xa5, 0xa5]);
        let before_zero_size = short;
        for (width, height) in [(0, 2), (2, 0)] {
            render_ui_boxes_rgba8(&mut short, width, height, [0; 4], &[]);
            assert_eq!(short, before_zero_size);
        }

        let mut pixel = [255, 0, 0, 255];
        fill_rect_rgba8(&mut pixel, 1, 1, 0, 0, 1, 1, [0, 255, 0, 128]);
        assert_eq!(pixel, [127, 128, 0, 255]);
    }

    fn read_square_software_pixels(
        gl: &GuestGlesContext,
        mem: &mut GuestMemory,
        side: u32,
    ) -> Vec<u8> {
        let mut pixels = vec![0; (side * side * 4) as usize];
        gl.read_pixels_rgba8(mem, 0x3_0000, side, side).unwrap();
        mem.read(0x3_0000, &mut pixels).unwrap();
        pixels
    }

    #[test]
    fn software_rgba8_frame_preserves_subsequent_triangle_draw() {
        const SIDE: u32 = 16;
        let vs = b"#version 300 es\nlayout(location=0) in vec2 pos;\nvoid main(){ gl_Position=vec4(pos,0.0,1.0); }\n";
        let fs = b"#version 300 es\nprecision mediump float;\nuniform vec4 u_color;\nout vec4 o;\nvoid main(){ o=u_color; }\n";
        let vertices: Vec<_> = [-1.0f32, -1.0, 1.0, -1.0, -1.0, 1.0]
            .iter()
            .flat_map(|f| f.to_le_bytes())
            .collect();
        let red = [255, 0, 0, 255];
        let blue = [0, 0, 255, 255];
        let green = [0, 255, 0, 255];
        // Bottom-up pixel centers exactly on the diagonal belong to the background.
        let triangle = |background| {
            (0..SIDE * SIDE)
                .flat_map(|i| {
                    if i % SIDE + i / SIDE < SIDE - 1 {
                        red
                    } else {
                        background
                    }
                })
                .collect::<Vec<_>>()
        };
        let fully_green = green.repeat((SIDE * SIDE) as usize);
        for overlay in [false, true] {
            let mut mem = GuestMemory::new();
            mem.map(0x1_0000, vs.len(), Perms::READ, vs).unwrap();
            mem.map(0x1_1000, fs.len(), Perms::READ, fs).unwrap();
            mem.map(0x2_0000, vertices.len(), Perms::READ, &vertices)
                .unwrap();
            mem.map(0x3_0000, fully_green.len(), Perms::READ_WRITE, &[])
                .unwrap();
            let mut gl = GuestGlesContext::new();
            assert_eq!(gl.backend_kind(), RenderBackendKind::Software);
            gl.create_surface(SIDE, SIDE).unwrap();
            let vertex = gl
                .compile_shader(&mem, ShaderKind::Vertex, 0x1_0000, vs.len())
                .unwrap();
            let fragment = gl
                .compile_shader(&mem, ShaderKind::Fragment, 0x1_1000, fs.len())
                .unwrap();
            let program = gl.create_program(vertex, fragment).unwrap();
            gl.use_program(program).unwrap();
            gl.set_uniform_4f("u_color", [1.0, 0.0, 0.0, 1.0]).unwrap();
            let buffer = gl.upload_buffer(&mem, 0x2_0000, vertices.len(), 8).unwrap();
            gl.bind_buffer(buffer).unwrap();
            gl.vertex_attrib_pointer(0, 2, 8, 0).unwrap();
            gl.enable_vertex_attrib_array(0, true).unwrap();
            gl.clear_color(0.0, 0.0, 1.0, 1.0);
            gl.clear().unwrap();
            gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();
            assert_eq!(
                read_square_software_pixels(&gl, &mut mem, SIDE),
                triangle(blue)
            );

            if overlay {
                gl.render_rgba8_frame(&fully_green, SIDE, SIDE).unwrap();
            } else {
                gl.clear_color(0.0, 1.0, 0.0, 1.0);
                gl.clear().unwrap();
            }
            assert_eq!(
                read_square_software_pixels(&gl, &mut mem, SIDE),
                fully_green
            );
            gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();
            let pixels = read_square_software_pixels(&gl, &mut mem, SIDE);
            assert_eq!(&pixels[4 * (SIDE as usize + 1)..][..4], &red);
            assert_eq!(&pixels[4 * (14 * SIDE as usize + 14)..][..4], &green);
            assert_eq!(pixels, triangle(green));
        }
    }

    #[test]
    fn rgba8_frame_rejects_bad_lengths_and_respects_texture_limit() {
        let mut gl = GuestGlesContext::new();
        gl.create_surface(1, 1).unwrap();
        assert!(matches!(
            gl.render_rgba8_frame(&[0; 3], 1, 1),
            Err(GlesError::InvalidDimensions { .. })
        ));
        let mut mem = GuestMemory::new();
        mem.map(0x1_0000, 4, Perms::READ, &[0; 4]).unwrap();
        for _ in 0..MAX_TEXTURES {
            gl.upload_texture_rgba8(&mem, 0x1_0000, 1, 1).unwrap();
        }
        assert!(matches!(
            gl.render_rgba8_frame(&[0; 4], 1, 1),
            Err(GlesError::ResourceLimit("texture limit exceeded"))
        ));
    }

    #[test]
    fn software_rgba8_frame_preserves_captured_layout_and_ignores_caller_divisors() {
        const SIDE: u32 = 8;
        let mut mem = GuestMemory::new();
        let storage = [0u8; 48];
        mem.map(0x2_0000, storage.len(), Perms::READ, &storage)
            .unwrap();
        mem.map(0x3_0000, (SIDE * SIDE * 4) as usize, Perms::READ_WRITE, &[])
            .unwrap();
        let mut gl = GuestGlesContext::new();
        gl.create_surface(SIDE, SIDE).unwrap();

        let pos = gl.upload_buffer(&mem, 0x2_0000, storage.len(), 16).unwrap();
        gl.bind_buffer(pos).unwrap();
        gl.vertex_attrib_pointer(0, 3, 16, 4).unwrap();
        gl.enable_vertex_attrib_array(0, true).unwrap();
        gl.vertex_attrib_divisor(0, 2).unwrap();
        let uv = gl.upload_buffer(&mem, 0x2_0000, storage.len(), 16).unwrap();
        gl.bind_buffer(uv).unwrap();
        gl.vertex_attrib_i_pointer(1, 2, IntAttribType::UnsignedInt, 16, 8)
            .unwrap();
        gl.vertex_attrib_divisor(1, 3).unwrap();
        gl.vertex_attrib_pointer(7, 4, 16, 0).unwrap();
        gl.enable_vertex_attrib_array(7, true).unwrap();
        let before = (gl.attribs, gl.attrib_int_types, gl.bound_buffer);

        // Unequal halves prove the helper reads varying UVs rather than a single instance value.
        let green = [0, 255, 0, 255].repeat((SIDE * SIDE / 2) as usize);
        let blue = [0, 0, 255, 255].repeat((SIDE * SIDE / 2) as usize);
        let input = [green.as_slice(), blue.as_slice()].concat();
        let bottom_up = [blue.as_slice(), green.as_slice()].concat();
        gl.render_rgba8_frame(&input, SIDE, SIDE).unwrap();
        assert_eq!(read_square_software_pixels(&gl, &mut mem, SIDE), bottom_up);
        assert_eq!((gl.attribs, gl.attrib_int_types, gl.bound_buffer), before);
    }

    #[test]
    fn software_rgba8_frame_preserves_split_read_and_draw_bindings() {
        const SIDE: u32 = 4;
        const ADDR: u64 = 0x3_0000;
        let red = [255, 0, 0, 255].repeat(16);
        let green = [0, 255, 0, 255].repeat(16);
        let cyan = [0, 255, 255, 255].repeat(16);
        let blue = [0, 0, 255, 255].repeat(8);
        let yellow = [255, 255, 0, 255].repeat(8);
        let overlay = [blue.as_slice(), yellow.as_slice()].concat();
        let bottom_up = [yellow.as_slice(), blue.as_slice()].concat();
        let before = [cyan.as_slice(), red.as_slice(), green.as_slice()];
        let after = [bottom_up.as_slice(), red.as_slice(), green.as_slice()];

        // Observe each binding through its documented read path, with guards around the write.
        let read = |gl: &mut GuestGlesContext, mem: &mut GuestMemory, typed: bool| {
            let mut out = [0xa5; 72];
            mem.write(ADDR, &out).unwrap();
            if typed {
                assert!(matches!(
                    gl.dispatch_command(
                        mem,
                        &GlesCommand::ReadPixelsRgba8 {
                            dst_addr: ADDR + 4,
                            width: SIDE,
                            height: SIDE,
                        },
                    ),
                    Ok(GlesCommandResult::Unit)
                ));
            } else {
                gl.read_pixels_rgba8(mem, ADDR + 4, SIDE, SIDE).unwrap();
            }
            mem.read(ADDR, &mut out).unwrap();
            assert_eq!(&out[..4], &[0xa5; 4]);
            assert_eq!(&out[68..], &[0xa5; 4]);
            out[4..68].to_vec()
        };

        let mut wrong_read = Vec::new();
        for draw in 0..3 {
            for src in 0..3 {
                let mut gl = GuestGlesContext::new();
                assert_eq!(gl.backend_kind(), RenderBackendKind::Software);
                gl.create_surface(SIDE, SIDE).unwrap();
                gl.clear_color(0.0, 1.0, 1.0, 1.0);
                gl.clear().unwrap();
                let mut mem = GuestMemory::new();
                mem.map(0x1_0000, 64, Perms::READ, &red).unwrap();
                mem.map(0x1_1000, 64, Perms::READ, &green).unwrap();
                mem.map(ADDR, 72, Perms::READ_WRITE, &[]).unwrap();
                let mut targets = [None; 3];
                for (index, addr) in [(1, 0x1_0000), (2, 0x1_1000)] {
                    let texture = gl.upload_texture_rgba8(&mem, addr, SIDE, SIDE).unwrap();
                    let fbo = gl.create_framebuffer().unwrap();
                    gl.bind_framebuffer(Some(fbo)).unwrap();
                    gl.framebuffer_texture_2d(Some(texture)).unwrap();
                    targets[index] = Some(fbo);
                }
                gl.bind_framebuffer_target(FramebufferTarget::Draw, targets[draw])
                    .unwrap();
                gl.bind_framebuffer_target(FramebufferTarget::Read, targets[src])
                    .unwrap();
                assert_eq!(read(&mut gl, &mut mem, false), before[draw]);
                assert_eq!(read(&mut gl, &mut mem, true), before[src]);

                gl.render_rgba8_frame(&overlay, SIDE, SIDE).unwrap();
                assert_eq!(gl.bound_framebuffer, targets[draw]);
                assert_eq!(read(&mut gl, &mut mem, false), after[draw]);
                let actual = read(&mut gl, &mut mem, true);
                if gl.bound_read_framebuffer != targets[src] || actual != after[src] {
                    wrong_read.push(format!(
                        "DRAW {draw}, READ {src}: first RGBA {:?}, expected {:?}",
                        &actual[..4],
                        &after[src][..4]
                    ));
                }
                // Only the default surface may change. Verify the whole default and both FBO
                // color attachments after each of the nine binding combinations.
                for (index, &target) in targets.iter().enumerate() {
                    gl.bind_framebuffer_target(FramebufferTarget::Read, target)
                        .unwrap();
                    assert_eq!(read(&mut gl, &mut mem, true), after[index]);
                }
                assert_eq!(gl.bound_framebuffer, targets[draw]);
            }
        }
        assert!(
            wrong_read.is_empty(),
            "read binding lost after overlay: {wrong_read:#?}"
        );
    }

    const DRAW_BUFFER_RED: [u8; 4] = [255, 0, 0, 255];
    const DRAW_BUFFER_GREEN: [u8; 4] = [0, 255, 0, 255];
    const DRAW_BUFFER_BLUE: [u8; 4] = [0, 0, 255, 255];
    const DRAW_BUFFER_YELLOW: [u8; 4] = [255, 255, 0, 255];
    const DRAW_BUFFER_CYAN: [u8; 4] = [0, 255, 255, 255];
    const DRAW_BUFFER_MAGENTA: [u8; 4] = [255, 0, 255, 255];
    const DRAW_BUFFER_WHITE: [u8; 4] = [255; 4];
    const DRAW_BUFFER_ADDR: u64 = 0x3_0000;

    fn draw_buffer_pixels(
        gl: &mut GuestGlesContext,
        mem: &mut GuestMemory,
        typed: bool,
    ) -> Vec<u8> {
        let mut out = [0xa5; 24];
        mem.write(DRAW_BUFFER_ADDR, &out).unwrap();
        if typed {
            assert!(matches!(
                gl.dispatch_command(
                    mem,
                    &GlesCommand::ReadPixelsRgba8 {
                        dst_addr: DRAW_BUFFER_ADDR + 4,
                        width: 2,
                        height: 2,
                    },
                ),
                Ok(GlesCommandResult::Unit)
            ));
        } else {
            gl.read_pixels_rgba8(mem, DRAW_BUFFER_ADDR + 4, 2, 2)
                .unwrap();
        }
        mem.read(DRAW_BUFFER_ADDR, &mut out).unwrap();
        assert_eq!(&out[..4], &[0xa5; 4]);
        assert_eq!(&out[20..], &[0xa5; 4]);
        assert_eq!(gl.get_error(), GL_NO_ERROR);
        out[4..20].to_vec()
    }

    fn draw_buffer_fixture_fbo(gl: &mut GuestGlesContext, mem: &GuestMemory) -> u32 {
        let texture = gl.upload_texture_rgba8(mem, 0x1_0000, 2, 2).unwrap();
        let fbo = gl.create_framebuffer().unwrap();
        gl.bind_framebuffer_target(FramebufferTarget::Draw, Some(fbo))
            .unwrap();
        gl.framebuffer_texture_2d(Some(texture)).unwrap();
        assert_eq!(
            gl.check_framebuffer_status().unwrap(),
            FramebufferStatus::Complete
        );
        fbo
    }

    fn draw_buffer_clear(gl: &mut GuestGlesContext, color: [u8; 4]) {
        let [r, g, b, a] = color.map(|v| f32::from(v) / 255.0);
        gl.clear_color(r, g, b, a);
        gl.clear_mask(true, false).unwrap();
    }

    fn draw_buffer_scene() -> (GuestGlesContext, GuestMemory, u32, u32) {
        let mut gl = GuestGlesContext::new();
        assert_eq!(gl.backend_kind(), RenderBackendKind::Software);
        gl.create_surface(2, 2).unwrap();
        let mut mem = GuestMemory::new();
        mem.map(0x1_0000, 16, Perms::READ, &[17, 34, 51, 255].repeat(4))
            .unwrap();
        mem.map(DRAW_BUFFER_ADDR, 24, Perms::READ_WRITE, &[])
            .unwrap();
        // Explicitly enable every target so cross-target tests do not depend on default state.
        gl.draw_buffers(&[GL_BACK]).unwrap();
        draw_buffer_clear(&mut gl, DRAW_BUFFER_BLUE);
        let a = draw_buffer_fixture_fbo(&mut gl, &mem);
        gl.draw_buffers(&[GL_COLOR_ATTACHMENT0]).unwrap();
        draw_buffer_clear(&mut gl, DRAW_BUFFER_RED);
        let b = draw_buffer_fixture_fbo(&mut gl, &mem);
        gl.draw_buffers(&[GL_COLOR_ATTACHMENT0]).unwrap();
        draw_buffer_clear(&mut gl, DRAW_BUFFER_GREEN);
        (gl, mem, a, b)
    }

    #[test]
    fn software_color_blit_obeys_destination_draw_buffer_selection() {
        let tex = [
            11, 22, 33, 0, 44, 55, 66, 85, 77, 88, 99, 170, 123, 134, 145, 255,
        ];
        let blue = [
            0, 0, 255, 255, 0, 0, 255, 255, 0, 0, 255, 255, 0, 0, 255, 255,
        ];
        let tex_into_blue_right = [
            0, 0, 255, 255, 44, 55, 66, 85, 0, 0, 255, 255, 123, 134, 145, 255,
        ];
        let blue_into_tex_right = [
            11, 22, 33, 0, 0, 0, 255, 255, 77, 88, 99, 170, 0, 0, 255, 255,
        ];
        let mut wrong = Vec::new();
        for from_fbo in [true, false] {
            for filter in [TextureFilter::Nearest, TextureFilter::Linear] {
                for dst_on in [true, false] {
                    for src_on in [true, false] {
                        for scissored in [false, true] {
                            let mut gl = GuestGlesContext::new();
                            assert_eq!(gl.backend_kind(), RenderBackendKind::Software);
                            gl.create_surface(2, 2).unwrap();
                            let mut mem = GuestMemory::new();
                            mem.map(0x1_0000, tex.len(), Perms::READ, &tex).unwrap();
                            mem.map(DRAW_BUFFER_ADDR, 24, Perms::READ_WRITE, &[])
                                .unwrap();
                            draw_buffer_clear(&mut gl, DRAW_BUFFER_BLUE);
                            let fbo = draw_buffer_fixture_fbo(&mut gl, &mem);
                            let (src, dst, src_pixels, dst_pixels, partial, src_enum, dst_enum) =
                                if from_fbo {
                                    (
                                        Some(fbo),
                                        None,
                                        tex,
                                        blue,
                                        tex_into_blue_right,
                                        GL_COLOR_ATTACHMENT0,
                                        GL_BACK,
                                    )
                                } else {
                                    (
                                        None,
                                        Some(fbo),
                                        blue,
                                        tex,
                                        blue_into_tex_right,
                                        GL_BACK,
                                        GL_COLOR_ATTACHMENT0,
                                    )
                                };
                            // The source object's draw selector must not affect READ.
                            gl.bind_framebuffer_target(FramebufferTarget::Draw, src)
                                .unwrap();
                            gl.draw_buffers(&[if src_on { src_enum } else { GL_NONE }])
                                .unwrap();
                            gl.bind_framebuffer_target(FramebufferTarget::Draw, dst)
                                .unwrap();
                            gl.draw_buffers(&[if dst_on { dst_enum } else { GL_NONE }])
                                .unwrap();
                            gl.bind_framebuffer_target(FramebufferTarget::Read, src)
                                .unwrap();
                            assert_eq!(draw_buffer_pixels(&mut gl, &mut mem, true), src_pixels);
                            assert_eq!(draw_buffer_pixels(&mut gl, &mut mem, false), dst_pixels);
                            gl.scissor(1, 0, 1, 2).unwrap();
                            gl.set_scissor_test(scissored);
                            gl.dispatch_command(
                                &mut mem,
                                &GlesCommand::BlitFramebuffer {
                                    src_x0: 0,
                                    src_y0: 0,
                                    src_x1: 2,
                                    src_y1: 2,
                                    dst_x0: 0,
                                    dst_y0: 0,
                                    dst_x1: 2,
                                    dst_y1: 2,
                                    filter,
                                },
                            )
                            .unwrap();
                            // The helper checks full readback guards and sticky errors.
                            assert_eq!(draw_buffer_pixels(&mut gl, &mut mem, true), src_pixels);
                            assert_eq!(
                                (gl.bound_framebuffer, gl.bound_read_framebuffer),
                                (dst, src)
                            );
                            let actual = draw_buffer_pixels(&mut gl, &mut mem, false);
                            let expected = if !dst_on {
                                dst_pixels
                            } else if scissored {
                                partial
                            } else {
                                src_pixels
                            };
                            if actual != expected {
                                wrong.push(format!(
                                    "from FBO: {from_fbo}, filter: {filter:?}, source DRAW on: {src_on}, destination DRAW on: {dst_on}, scissor: {scissored}: {actual:?}, expected {expected:?}"
                                ));
                            }
                        }
                    }
                }
            }
        }
        assert!(
            wrong.is_empty(),
            "color blit selector mismatches: {wrong:#?}"
        );
    }

    #[test]
    fn software_draw_buffers_are_per_framebuffer_for_clear_and_draw() {
        let mut wrong = Vec::new();
        for method in ["clear_mask", "ClearBufferFv", "DrawArrays"] {
            let (mut gl, mut mem, a, b) = draw_buffer_scene();

            if method == "DrawArrays" {
                let vs = b"#version 300 es\nlayout(location=0) in vec2 pos;\nvoid main(){ gl_Position=vec4(pos,0.0,1.0); }\n";
                let fs = b"#version 300 es\nprecision mediump float;\nuniform vec4 u_color;\nout vec4 o;\nvoid main(){ o=u_color; }\n";
                let verts: Vec<u8> = [
                    -1.0f32, -1.0, 1.0, -1.0, 1.0, 1.0, -1.0, -1.0, 1.0, 1.0, -1.0, 1.0,
                ]
                .into_iter()
                .flat_map(|v| v.to_le_bytes())
                .collect();
                mem.map(0x1_1000, vs.len(), Perms::READ, vs).unwrap();
                mem.map(0x1_2000, fs.len(), Perms::READ, fs).unwrap();
                mem.map(0x1_3000, verts.len(), Perms::READ, &verts).unwrap();
                let v = gl
                    .compile_shader(&mem, ShaderKind::Vertex, 0x1_1000, vs.len())
                    .unwrap();
                let f = gl
                    .compile_shader(&mem, ShaderKind::Fragment, 0x1_2000, fs.len())
                    .unwrap();
                let p = gl.create_program(v, f).unwrap();
                gl.use_program(p).unwrap();
                let vbo = gl.upload_buffer(&mem, 0x1_3000, verts.len(), 8).unwrap();
                gl.bind_buffer(vbo).unwrap();
                gl.vertex_attrib_pointer(0, 2, 8, 0).unwrap();
                gl.enable_vertex_attrib_array(0, true).unwrap();
            }
            let write = |gl: &mut GuestGlesContext, mem: &mut GuestMemory, color: [u8; 4]| {
                let rgba = color.map(|v| f32::from(v) / 255.0);
                match method {
                    "clear_mask" => draw_buffer_clear(gl, color),
                    "ClearBufferFv" => {
                        gl.dispatch_command(
                            mem,
                            &GlesCommand::ClearBufferFv {
                                buffer: GL_COLOR,
                                drawbuffer: 0,
                                values: rgba.to_vec(),
                            },
                        )
                        .unwrap();
                    }
                    "DrawArrays" => {
                        gl.set_uniform_4f("u_color", rgba).unwrap();
                        gl.draw_arrays(DrawMode::Triangles, 0, 6).unwrap();
                    }
                    _ => unreachable!(),
                }
                assert_eq!(gl.get_error(), GL_NO_ERROR);
            };
            let mut compare = |stage: &str, observed: Vec<u8>, expected: [u8; 4]| {
                if observed != expected.repeat(4) {
                    wrong.push(format!(
                        "{method}, {stage}: {:?}, expected {:?}",
                        observed,
                        expected.repeat(4)
                    ));
                }
            };

            gl.bind_framebuffer(Some(a)).unwrap();
            gl.dispatch_command(&mut mem, &GlesCommand::DrawBuffers(vec![GL_NONE]))
                .unwrap();
            write(&mut gl, &mut mem, DRAW_BUFFER_YELLOW);
            assert_eq!(
                draw_buffer_pixels(&mut gl, &mut mem, false),
                DRAW_BUFFER_RED.repeat(4)
            );
            gl.bind_framebuffer_target(FramebufferTarget::Read, Some(b))
                .unwrap();
            assert_eq!(
                draw_buffer_pixels(&mut gl, &mut mem, true),
                DRAW_BUFFER_GREEN.repeat(4)
            );
            write(&mut gl, &mut mem, DRAW_BUFFER_WHITE);
            assert_eq!(
                draw_buffer_pixels(&mut gl, &mut mem, false),
                DRAW_BUFFER_RED.repeat(4)
            );

            // B and the default were already enabled. A selecting NONE must not disable them.
            gl.bind_framebuffer_target(FramebufferTarget::Draw, Some(b))
                .unwrap();
            write(&mut gl, &mut mem, DRAW_BUFFER_MAGENTA);
            compare(
                "B preserved-enabled",
                draw_buffer_pixels(&mut gl, &mut mem, false),
                DRAW_BUFFER_MAGENTA,
            );
            gl.bind_framebuffer_target(FramebufferTarget::Draw, None)
                .unwrap();
            write(&mut gl, &mut mem, DRAW_BUFFER_CYAN);
            compare(
                "default preserved-BACK",
                draw_buffer_pixels(&mut gl, &mut mem, false),
                DRAW_BUFFER_CYAN,
            );

            gl.bind_framebuffer_target(FramebufferTarget::Draw, Some(b))
                .unwrap();
            gl.draw_buffers(&[GL_COLOR_ATTACHMENT0]).unwrap();
            write(&mut gl, &mut mem, DRAW_BUFFER_MAGENTA);
            assert_eq!(
                draw_buffer_pixels(&mut gl, &mut mem, false),
                DRAW_BUFFER_MAGENTA.repeat(4)
            );
            gl.bind_framebuffer_target(FramebufferTarget::Read, Some(a))
                .unwrap();
            assert_eq!(
                draw_buffer_pixels(&mut gl, &mut mem, true),
                DRAW_BUFFER_RED.repeat(4)
            );
            write(&mut gl, &mut mem, DRAW_BUFFER_YELLOW);
            assert_eq!(
                draw_buffer_pixels(&mut gl, &mut mem, false),
                DRAW_BUFFER_YELLOW.repeat(4)
            );
            gl.bind_framebuffer_target(FramebufferTarget::Draw, Some(a))
                .unwrap();
            write(&mut gl, &mut mem, DRAW_BUFFER_WHITE);
            compare(
                "A restored-NONE",
                draw_buffer_pixels(&mut gl, &mut mem, true),
                DRAW_BUFFER_RED,
            );
            gl.bind_framebuffer_target(FramebufferTarget::Read, Some(b))
                .unwrap();
            assert_eq!(
                draw_buffer_pixels(&mut gl, &mut mem, true),
                DRAW_BUFFER_YELLOW.repeat(4)
            );
        }
        assert!(wrong.is_empty(), "draw buffer state leaked: {wrong:#?}");
    }

    #[test]
    fn software_overlay_restores_default_draw_buffer_selection() {
        let overlay = [18, 52, 86, 255].repeat(4);
        let mut wrong = Vec::new();
        for default_enabled in [false, true] {
            for fbo_enabled in [false, true] {
                for draw_default in [false, true] {
                    let (mut gl, mut mem, a, b) = draw_buffer_scene();
                    gl.bind_framebuffer_target(FramebufferTarget::Draw, None)
                        .unwrap();
                    gl.draw_buffers(&[if default_enabled { GL_BACK } else { GL_NONE }])
                        .unwrap();
                    gl.bind_framebuffer_target(FramebufferTarget::Draw, Some(a))
                        .unwrap();
                    gl.draw_buffers(&[if fbo_enabled {
                        GL_COLOR_ATTACHMENT0
                    } else {
                        GL_NONE
                    }])
                    .unwrap();
                    let draw = if draw_default { None } else { Some(a) };
                    gl.bind_framebuffer_target(FramebufferTarget::Draw, draw)
                        .unwrap();
                    gl.bind_framebuffer_target(FramebufferTarget::Read, Some(b))
                        .unwrap();

                    gl.render_rgba8_frame(&overlay, 2, 2).unwrap();
                    assert_eq!(
                        (gl.bound_framebuffer, gl.bound_read_framebuffer),
                        (draw, Some(b))
                    );
                    assert_eq!(
                        draw_buffer_pixels(&mut gl, &mut mem, true),
                        DRAW_BUFFER_GREEN.repeat(4)
                    );
                    let context = (default_enabled, fbo_enabled, draw_default);
                    if !draw_default {
                        assert_eq!(
                            draw_buffer_pixels(&mut gl, &mut mem, false),
                            DRAW_BUFFER_RED.repeat(4)
                        );
                    }

                    gl.bind_framebuffer_target(FramebufferTarget::Draw, None)
                        .unwrap();
                    assert_eq!(
                        draw_buffer_pixels(&mut gl, &mut mem, false),
                        overlay,
                        "{context:?}"
                    );
                    draw_buffer_clear(&mut gl, DRAW_BUFFER_WHITE);
                    let expected = if default_enabled {
                        DRAW_BUFFER_WHITE.repeat(4)
                    } else {
                        overlay.clone()
                    };
                    let actual = draw_buffer_pixels(&mut gl, &mut mem, false);
                    if actual != expected {
                        wrong.push(format!(
                            "{context:?} default selection: {actual:?}, expected {expected:?}"
                        ));
                    }

                    gl.bind_framebuffer_target(FramebufferTarget::Draw, Some(a))
                        .unwrap();
                    draw_buffer_clear(&mut gl, DRAW_BUFFER_YELLOW);
                    let expected = if fbo_enabled {
                        DRAW_BUFFER_YELLOW
                    } else {
                        DRAW_BUFFER_RED
                    }
                    .repeat(4);
                    let actual = draw_buffer_pixels(&mut gl, &mut mem, false);
                    if actual != expected {
                        wrong.push(format!(
                            "{context:?} FBO selection: {actual:?}, expected {expected:?}"
                        ));
                    }
                    assert_eq!(
                        draw_buffer_pixels(&mut gl, &mut mem, true),
                        DRAW_BUFFER_GREEN.repeat(4)
                    );
                }
            }
        }
        assert!(
            wrong.is_empty(),
            "overlay draw buffer selection leaked: {wrong:#?}"
        );
    }

    #[test]
    fn software_draw_buffers_preserve_default_and_fresh_fbo_state_on_delete() {
        let (mut gl, mut mem, a, b) = draw_buffer_scene();
        gl.bind_framebuffer_target(FramebufferTarget::Draw, Some(a))
            .unwrap();
        gl.draw_buffers(&[GL_NONE]).unwrap();
        let fresh = draw_buffer_fixture_fbo(&mut gl, &mem);
        draw_buffer_clear(&mut gl, DRAW_BUFFER_MAGENTA);
        let fresh_pixels = draw_buffer_pixels(&mut gl, &mut mem, false);
        gl.bind_framebuffer_target(FramebufferTarget::Draw, Some(a))
            .unwrap();
        gl.draw_buffers(&[GL_NONE]).unwrap();
        gl.bind_framebuffer_target(FramebufferTarget::Read, Some(b))
            .unwrap();
        gl.delete_framebuffer(a).unwrap();
        assert_eq!(
            (gl.bound_framebuffer, gl.bound_read_framebuffer),
            (None, Some(b))
        );
        draw_buffer_clear(&mut gl, DRAW_BUFFER_WHITE);
        let default_after_delete = draw_buffer_pixels(&mut gl, &mut mem, false);
        assert_eq!(
            draw_buffer_pixels(&mut gl, &mut mem, true),
            DRAW_BUFFER_GREEN.repeat(4)
        );

        // A disabled default must still be disabled after deleting an enabled DRAW FBO.
        gl.draw_buffers(&[GL_NONE]).unwrap();
        gl.bind_framebuffer_target(FramebufferTarget::Draw, Some(fresh))
            .unwrap();
        gl.draw_buffers(&[GL_COLOR_ATTACHMENT0]).unwrap();
        gl.delete_framebuffer(fresh).unwrap();
        draw_buffer_clear(&mut gl, DRAW_BUFFER_CYAN);
        let default_after_second_delete = draw_buffer_pixels(&mut gl, &mut mem, false);
        assert_eq!(
            draw_buffer_pixels(&mut gl, &mut mem, true),
            DRAW_BUFFER_GREEN.repeat(4)
        );

        // Deleting only the READ target does not change the default DRAW selector.
        gl.draw_buffers(&[GL_NONE]).unwrap();
        gl.delete_framebuffer(b).unwrap();
        assert_eq!(
            (gl.bound_framebuffer, gl.bound_read_framebuffer),
            (None, None)
        );
        draw_buffer_clear(&mut gl, DRAW_BUFFER_YELLOW);
        assert_eq!(
            draw_buffer_pixels(&mut gl, &mut mem, true),
            default_after_second_delete
        );

        // Replacing pixel storage on the same context does not change its selector.
        gl.create_surface(2, 2).unwrap();
        draw_buffer_clear(&mut gl, DRAW_BUFFER_BLUE);
        assert_eq!(draw_buffer_pixels(&mut gl, &mut mem, false), vec![0; 16]);
        // A new context starts with default color output enabled.
        let mut fresh_context = GuestGlesContext::new();
        fresh_context.create_surface(2, 2).unwrap();
        draw_buffer_clear(&mut fresh_context, DRAW_BUFFER_RED);
        assert_eq!(
            draw_buffer_pixels(&mut fresh_context, &mut mem, false),
            DRAW_BUFFER_RED.repeat(4)
        );

        assert_eq!(
            (
                fresh_pixels,
                default_after_delete,
                default_after_second_delete
            ),
            (
                DRAW_BUFFER_MAGENTA.repeat(4),
                DRAW_BUFFER_WHITE.repeat(4),
                DRAW_BUFFER_WHITE.repeat(4)
            ),
        );
    }

    const QUEUED_RESIZE: InputEvent = InputEvent::Resize {
        width: 5,
        height: 3,
        timestamp_ns: 10,
    };
    const QUEUED_MOVE: InputEvent = InputEvent::Touch {
        action: TouchAction::Move,
        pointer_id: 0,
        x: 2.0,
        y: 1.0,
        timestamp_ns: 11,
    };

    #[test]
    fn resize_waits_for_post_then_delivers_the_next_frame_at_the_new_size() {
        const OLD: [u8; 4] = [17, 34, 51, 255];
        const BLUE: [u8; 4] = [0, 0, 255, 255];
        const RED: [u8; 4] = [255, 0, 0, 255];

        let mut window = ANativeWindow::new(4, 4, SurfaceFormat::Rgba8888).unwrap();
        let mut gl = GuestGlesContext::new();
        gl.attach_native_window(&window).unwrap();
        let (buffer, pixels) = window.lock().unwrap();
        assert_eq!((buffer.width, buffer.height, buffer.stride), (4, 4, 4));
        assert_eq!(buffer.format, SurfaceFormat::Rgba8888);
        for pixel in pixels.chunks_exact_mut(4) {
            pixel.copy_from_slice(&OLD);
        }
        let mut queue = InputEventQueue::new(2).unwrap();
        queue.push(QUEUED_RESIZE).unwrap();
        queue.push(QUEUED_MOVE).unwrap();

        let blocked = queue.dispatch_next_to_window(&mut window);
        let blocked_queue = (queue.peek().copied(), queue.len(), queue.processed_count());
        let blocked_window = (
            window.width(),
            window.height(),
            window.generation(),
            window.resize_count(),
            window.present_count(),
        );
        assert_eq!(window.unlock_and_post().unwrap(), 1);
        let old_frame = window.last_frame().unwrap();
        assert_eq!(old_frame, OLD.repeat(16));

        let first = queue.dispatch_next_to_window(&mut window).unwrap();
        let second = queue.dispatch_next_to_window(&mut window).unwrap();
        let retired = (queue.len(), queue.processed_count(), queue.dropped_count());
        let invalidated = window.last_frame().is_none();
        let (w, h) = (window.width(), window.height());
        let dirty = gl.sync_native_window(&window).unwrap();
        gl.clear_color(0.0, 0.0, 1.0, 1.0);
        gl.clear_mask(true, false).unwrap();
        // One right-edge pixel makes the expected byte offset depend on the row width.
        gl.scissor(w - 1, 1, 1, 1).unwrap();
        gl.set_scissor_test(true);
        gl.clear_color(1.0, 0.0, 0.0, 1.0);
        gl.clear_mask(true, false).unwrap();
        let presented = gl.swap_buffers(&mut window).unwrap();
        let next = window.last_frame().unwrap();

        assert_eq!(blocked, Err(GlesError::WindowLocked));
        assert_eq!(blocked_queue, (Some(QUEUED_RESIZE), 2, 0));
        assert_eq!(blocked_window, (4, 4, 1, 0, 0));
        assert_eq!((first, second), (Some(QUEUED_RESIZE), Some(QUEUED_MOVE)));
        assert_eq!(retired, (0, 2, 0));
        assert_eq!((w, h), (5, 3));
        assert_eq!((window.generation(), window.resize_count()), (2, 1));
        assert!(invalidated && dirty);
        assert_eq!(gl.surface_dimensions(), Some((5, 3)));
        assert_eq!(presented, 2);
        let mut expected = BLUE.repeat(15);
        expected[36..40].copy_from_slice(&RED);
        assert_eq!(next, expected);
    }

    #[test]
    fn destroyed_surface_consumes_resize_and_existing_drop_counter_is_unchanged() {
        let mut window = ANativeWindow::new(4, 4, SurfaceFormat::Rgba8888).unwrap();
        assert_eq!(window.release().unwrap(), 0);
        let mut queue = InputEventQueue::new(2).unwrap();
        queue.push(QUEUED_RESIZE).unwrap();
        queue.push(QUEUED_MOVE).unwrap();
        assert_eq!(queue.push(QUEUED_MOVE), Err(GlesError::InputQueueFull));
        assert_eq!(queue.dropped_count(), 1);
        assert_eq!(
            queue.dispatch_next_to_window(&mut window),
            Err(GlesError::InvalidWindowState("destroyed"))
        );
        assert_eq!(queue.peek(), Some(&QUEUED_MOVE));
        assert_eq!(queue.processed_count(), 1);
        assert_eq!(
            queue.dispatch_next_to_window(&mut window),
            Ok(Some(QUEUED_MOVE))
        );
        assert_eq!(queue.dispatch_next_to_window(&mut window), Ok(None));
        assert_eq!((queue.processed_count(), queue.dropped_count()), (2, 1));
        assert_eq!(
            (window.width(), window.height(), window.resize_count()),
            (4, 4, 0)
        );
        assert_eq!(window.present_count(), 0);
    }

    fn setup_legacy_textured_stencil_draw() -> (GuestGlesContext, GuestMemory, [u8; 16]) {
        let mut mem = GuestMemory::new();
        // The same legacy Stage 2A setup as clear_draw_solid_textured_and_guest_readback:
        // a valid bound program and buffer, but no enabled vertex attributes.
        let vs = b"#version 300 es\nlayout(location=0) in vec2 pos;\nvoid main(){ gl_Position=vec4(pos,0.0,1.0); }\n";
        let fs = b"#version 300 es\nprecision mediump float;\nuniform vec4 u_color;\nout vec4 o;\nvoid main(){ o=u_color; }\n";
        let verts: Vec<u8> = [0.0f32, 0.0, 1.0, 0.0, 0.0, 1.0]
            .iter()
            .flat_map(|f| f.to_le_bytes())
            .collect();
        let tex = [
            18, 34, 56, 0, 92, 107, 120, 64, 125, 144, 169, 192, 202, 222, 244, 255,
        ];
        mem.map(0x1_0000, vs.len(), Perms::READ, vs).unwrap();
        mem.map(0x1_1000, fs.len(), Perms::READ, fs).unwrap();
        mem.map(0x1_2000, verts.len(), Perms::READ, &verts).unwrap();
        mem.map(0x1_3000, tex.len(), Perms::READ, &tex).unwrap();
        mem.map(0x3_0000, tex.len(), Perms::READ_WRITE, &[])
            .unwrap();
        let mut gl = GuestGlesContext::new();
        assert_eq!(gl.backend_kind(), RenderBackendKind::Software);
        gl.create_surface(2, 2).unwrap();
        let vertex = gl
            .compile_shader(&mem, ShaderKind::Vertex, 0x1_0000, vs.len())
            .unwrap();
        let fragment = gl
            .compile_shader(&mem, ShaderKind::Fragment, 0x1_1000, fs.len())
            .unwrap();
        let program = gl.create_program(vertex, fragment).unwrap();
        gl.use_program(program).unwrap();
        let buffer = gl.upload_buffer(&mem, 0x1_2000, verts.len(), 8).unwrap();
        gl.bind_buffer(buffer).unwrap();
        let texture = gl.upload_texture_rgba8(&mem, 0x1_3000, 2, 2).unwrap();
        gl.bind_texture(Some(texture)).unwrap();
        gl.set_uniform_4f("u_color", [1.0; 4]).unwrap();
        gl.clear_color(0.0, 0.0, 1.0, 1.0);
        gl.clear_stencil(0xa5);
        gl.stencil_mask(0xff);
        gl.clear_mask_all(true, false, true).unwrap();
        gl.stencil_mask(0x0f);
        gl.reset_draw_stats();
        (gl, mem, tex)
    }

    #[test]
    fn legacy_textured_draw_applies_stencil_fail_op_and_rejects_pixels() {
        // The full-surface scissor changes no coverage and forces the ordinary
        // fragment path. Both routes must reject all four fragments.
        for scissored in [true, false] {
            let (mut gl, mut mem, _) = setup_legacy_textured_stencil_draw();
            gl.scissor(0, 0, 2, 2).unwrap();
            gl.set_scissor_test(scissored);
            gl.set_stencil_test(true);
            gl.stencil_func(StencilFunc::Never, 0x37, 0xff);
            gl.stencil_op(StencilOp::Replace, StencilOp::Keep, StencilOp::Zero);
            gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();
            let observed = (
                read_square_software_pixels(&gl, &mut mem, 2),
                gl.read_stencil_u8(2, 2).unwrap(),
                gl.draw_stats(),
            );
            let expected = (
                [0, 0, 255, 255].repeat(4),
                vec![0xa7; 4], // Replace low nibble only (0xa5 -> 0xa7).
                DrawStats {
                    draw_calls: 1,
                    vertices_submitted: 3,
                    primitives_rasterized: 1,
                    fragments_stencil_rejected: 4,
                    ..DrawStats::default()
                },
            );
            assert_eq!(observed, expected, "full scissor enabled: {scissored}");
        }
    }

    #[test]
    fn legacy_textured_draw_applies_stencil_pass_op_only_when_enabled() {
        for enabled in [false, true] {
            for scissored in [true, false] {
                let (mut gl, mut mem, tex) = setup_legacy_textured_stencil_draw();
                gl.scissor(0, 0, 2, 2).unwrap();
                gl.set_scissor_test(scissored);
                gl.set_stencil_test(enabled);
                gl.stencil_func(StencilFunc::Always, 0x3c, 0xff);
                gl.stencil_op(StencilOp::Zero, StencilOp::Keep, StencilOp::Replace);
                gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();
                let observed = (
                    read_square_software_pixels(&gl, &mut mem, 2),
                    gl.read_stencil_u8(2, 2).unwrap(),
                    gl.draw_stats(),
                );
                let expected = (
                    tex.to_vec(),
                    vec![if enabled { 0xac } else { 0xa5 }; 4],
                    DrawStats {
                        draw_calls: 1,
                        vertices_submitted: 3,
                        primitives_rasterized: 1,
                        fragments_written: 4,
                        ..DrawStats::default()
                    },
                );
                assert_eq!(
                    observed, expected,
                    "stencil enabled: {enabled}, full scissor enabled: {scissored}"
                );
            }
        }
    }

    #[test]
    fn clear_draw_solid_textured_and_guest_readback() {
        let mut mem = GuestMemory::new();
        let vs_src = b"#version 300 es\nlayout(location=0) in vec2 pos;\nvoid main(){ gl_Position=vec4(pos,0.0,1.0); }\n";
        let fs_src = b"#version 300 es\nprecision mediump float;\nuniform vec4 u_color;\nout vec4 o;\nvoid main(){ o=u_color; }\n";
        let verts: [f32; 6] = [0.0, 0.0, 1.0, 0.0, 0.0, 1.0];
        let vbytes: Vec<u8> = verts.iter().flat_map(|f| f.to_le_bytes()).collect();
        let tex_rgba = [
            200u8, 100, 50, 255, // (0,0)
            100, 200, 50, 255, // (1,0)
            50, 100, 200, 255, // (0,1)
            255, 255, 255, 255, // (1,1)
        ];

        mem.map(0x1_0000, vs_src.len(), Perms::READ, vs_src)
            .unwrap();
        mem.map(0x1_1000, fs_src.len(), Perms::READ, fs_src)
            .unwrap();
        mem.map(0x1_2000, vbytes.len(), Perms::READ, &vbytes)
            .unwrap();
        mem.map(0x1_3000, tex_rgba.len(), Perms::READ, &tex_rgba)
            .unwrap();
        mem.map(0x2_0000, 4 * 4 * 4, Perms::READ_WRITE, &[])
            .unwrap();

        let mut gl = GuestGlesContext::new();
        gl.create_surface(4, 4).unwrap();
        let vs = gl
            .compile_shader(&mem, ShaderKind::Vertex, 0x1_0000, vs_src.len())
            .unwrap();
        let fs = gl
            .compile_shader(&mem, ShaderKind::Fragment, 0x1_1000, fs_src.len())
            .unwrap();
        let prog = gl.create_program(vs, fs).unwrap();
        gl.use_program(prog).unwrap();
        let vbo = gl.upload_buffer(&mem, 0x1_2000, vbytes.len(), 8).unwrap();
        gl.bind_buffer(vbo).unwrap();

        // 1. Clear to (0.0, 0.5, 1.0, 1.0) -> (0, 128, 255, 255)
        gl.clear_color(0.0, 0.5, 1.0, 1.0);
        gl.clear().unwrap();
        gl.read_pixels_rgba8(&mut mem, 0x2_0000, 4, 4).unwrap();
        let mut out = [0u8; 64];
        mem.read(0x2_0000, &mut out).unwrap();
        assert_eq!(&out[0..4], &[0, 128, 255, 255]);

        // 2. Draw solid uniform color in sub-viewport (1, 1, 2, 2)
        gl.viewport(1, 1, 2, 2).unwrap();
        gl.set_uniform_4f("u_color", [1.0, 0.0, 0.0, 1.0]).unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();
        gl.read_pixels_rgba8(&mut mem, 0x2_0000, 4, 4).unwrap();
        mem.read(0x2_0000, &mut out).unwrap();
        assert_eq!(&out[0..4], &[0, 128, 255, 255]); // (0,0) untouched
        let px11 = (4 + 1) * 4;
        assert_eq!(&out[px11..px11 + 4], &[255, 0, 0, 255]); // (1,1) drawn

        // 3. Textured modulated draw across full 4x4 surface
        gl.viewport(0, 0, 4, 4).unwrap();
        let tex = gl.upload_texture_rgba8(&mem, 0x1_3000, 2, 2).unwrap();
        gl.bind_texture(Some(tex)).unwrap();
        gl.set_uniform_4f("u_color", [0.5, 1.0, 1.0, 1.0]).unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();
        gl.read_pixels_rgba8(&mut mem, 0x2_0000, 4, 4).unwrap();
        mem.read(0x2_0000, &mut out).unwrap();
        assert_eq!(&out[0..4], &[100, 100, 50, 255]); // (0,0): 200*0.5=100, 100*1=100, 50*1=50
    }

    #[test]
    fn negative_controls_viewport_shader_and_memory_faults() {
        let mut mem = GuestMemory::new();
        mem.map(0x1_0000, 16, Perms::READ, b"bad shader bytes")
            .unwrap();
        mem.map(0x1_1000, 4, Perms::READ, &[0xff, 0xfe, 0xfd, 0xfc])
            .unwrap();
        mem.map(0x3_0000, 16, Perms::READ, &[0u8; 16]).unwrap();

        let mut gl = GuestGlesContext::new();
        assert_eq!(
            gl.create_surface(0, 16),
            Err(GlesError::InvalidViewport {
                width: 0,
                height: 16
            })
        );
        assert_eq!(
            gl.create_surface(513, 4),
            Err(GlesError::InvalidViewport {
                width: 513,
                height: 4
            })
        );

        gl.create_surface(2, 2).unwrap();
        assert_eq!(
            gl.compile_shader(&mem, ShaderKind::Vertex, 0x1_0000, 16),
            Err(GlesError::InvalidShaderVersion)
        );
        assert_eq!(
            gl.compile_shader(&mem, ShaderKind::Fragment, 0x1_1000, 4),
            Err(GlesError::InvalidShaderUtf8)
        );
        assert_eq!(
            gl.upload_texture_rgba8(&mem, 0x1_0000, 0, 2),
            Err(GlesError::InvalidDimensions {
                width: 0,
                height: 2
            })
        );
        // Read-only destination rejected cleanly
        assert_eq!(
            gl.read_pixels_rgba8(&mut mem, 0x3_0000, 2, 2),
            Err(GlesError::Memory(MemError::PermissionDenied {
                address: 0x3_0000,
                access: Access::Write
            }))
        );
        // Unmapped destination rejected cleanly
        assert_eq!(
            gl.read_pixels_rgba8(&mut mem, 0x4_0000, 2, 2),
            Err(GlesError::Memory(MemError::Unmapped { address: 0x4_0000 }))
        );
        // Dimension mismatch rejected cleanly
        assert_eq!(
            gl.read_pixels_rgba8(&mut mem, 0x4_0000, 4, 2),
            Err(GlesError::InvalidDimensions {
                width: 4,
                height: 2
            })
        );
    }
}

#[cfg(test)]
#[rustfmt::skip]
#[path = "../fixtures/arm_egl_tex_redefine/texture_test_view.rs"]
mod texture_test_view;
