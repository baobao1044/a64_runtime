// Owned offscreen D3D11 WARP comparator. No window, swap chain, shaders,
// ANGLE, APK loading, dependency downloads or physical device requests.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <d3d11_1.h>
#include <dxgi.h>
#include <wrl/client.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cwchar>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using Microsoft::WRL::ComPtr;
static_assert(sizeof(void*) == 8, "official hosted Windows x64 only");

void require(bool ok, const char* why) {
    if (!ok) throw std::runtime_error(why);
}

void checked(HRESULT result, const char* stage) {
    if (FAILED(result)) {
        char fault[160] = {};
        std::snprintf(fault, sizeof(fault), "%s HRESULT=0x%08lX", stage, static_cast<unsigned long>(result));
        throw std::runtime_error(fault);
    }
}

bool system_module(HMODULE module, const wchar_t* name) {
    if (!module) return false;
    wchar_t expected[MAX_PATH] = {};
    wchar_t observed[MAX_PATH] = {};
    const UINT size = GetSystemDirectoryW(expected, MAX_PATH);
    if (size == 0 || size >= MAX_PATH) return false;
    std::wstring path(expected, size);
    path.append(L"\\").append(name);
    const DWORD actual = GetModuleFileNameW(module, observed, MAX_PATH);
    return actual != 0 && actual < MAX_PATH && _wcsicmp(observed, path.c_str()) == 0;
}

std::string ordinary_adapter_name(const wchar_t* name) {
    std::string result;
    for (size_t i = 0; name[i]; ++i) {
        const wchar_t next = name[i];
        if (next < 32 || next > 126) throw std::runtime_error("unexpected DXGI adapter description");
        result.push_back(static_cast<char>(next));
    }
    require(!result.empty() && result.size() <= 127, "empty/long DXGI adapter description");
    return result;
}

using ClearColor = std::array<float, 4>;
const ClearColor Black = {0, 0, 0, 0};
const ClearColor Red = {1, 0, 0, 1};
const ClearColor Blue = {0, 0, 1, 1};
const ClearColor Green = {0, 1, 0, 0};
const ClearColor White = {1, 1, 1, 1};

char rgba(const std::uint8_t* p) {
    if (p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 0) return 'K';
    if (p[0] == 255 && p[1] == 0 && p[2] == 0 && p[3] == 255) return 'R';
    if (p[0] == 0 && p[1] == 0 && p[2] == 255 && p[3] == 255) return 'B';
    if (p[0] == 0 && p[1] == 255 && p[2] == 0 && p[3] == 0) return 'G';
    if (p[0] == 255 && p[1] == 255 && p[2] == 255 && p[3] == 255) return 'W';
    throw std::runtime_error("readback pixel outside exact RGBA byte oracle");
}

struct Readback {
    std::string top_down;
    std::string guest_y;
    UINT row_pitch;
};

std::string join_rows(const std::vector<std::string>& rows, bool reverse) {
    std::string text;
    for (size_t i = 0; i < rows.size(); ++i) {
        if (i != 0) text.push_back('|');
        text += rows[reverse ? rows.size() - i - 1 : i];
    }
    return text;
}

class Offscreen {
    ID3D11DeviceContext1& context;
    const UINT width, height;
    ComPtr<ID3D11Texture2D> target;
    ComPtr<ID3D11Texture2D> staging;
    ComPtr<ID3D11RenderTargetView> view;

public:
    Offscreen(ID3D11Device& device, ID3D11DeviceContext1& execution, UINT w, UINT h)
        : context(execution), width(w), height(h) {
        require(w > 0 && w <= 5 && h > 0 && h <= 3, "out of owned fixture extent");
        D3D11_TEXTURE2D_DESC desc = {};
        desc.Width = w;
        desc.Height = h;
        desc.MipLevels = 1;
        desc.ArraySize = 1;
        desc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
        desc.SampleDesc.Count = 1;
        desc.Usage = D3D11_USAGE_DEFAULT;
        desc.BindFlags = D3D11_BIND_RENDER_TARGET;
        checked(device.CreateTexture2D(&desc, nullptr, &target), "create RGBA render target");
        checked(device.CreateRenderTargetView(target.Get(), nullptr, &view), "create RGBA render-target view");
        desc.Usage = D3D11_USAGE_STAGING;
        desc.BindFlags = 0;
        desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
        checked(device.CreateTexture2D(&desc, nullptr, &staging), "create CPU readback staging texture");
    }

    void whole(const ClearColor& color) {
        context.ClearRenderTargetView(view.Get(), color.data());
    }

    // Translate fixed increasing guest-y coordinates into D3D's top-down
    // rectangle convention before checking both row orders in readback.
    void guest_rect(UINT x, UINT y, UINT w, UINT h, const ClearColor& color) {
        require(w > 0 && h > 0 && x <= width && y <= height && w <= width - x && h <= height - y,
                "out of owned clear extent");
        const D3D11_RECT rect = {static_cast<LONG>(x), static_cast<LONG>(height - y - h),
                                static_cast<LONG>(x + w), static_cast<LONG>(height - y)};
        context.ClearView(view.Get(), color.data(), &rect, 1);
    }

    Readback read() {
        context.CopyResource(staging.Get(), target.Get());
        D3D11_MAPPED_SUBRESOURCE mapped = {};
        checked(context.Map(staging.Get(), 0, D3D11_MAP_READ, 0, &mapped), "map CPU staging texture");
        struct Unmap {
            ID3D11DeviceContext1& context;
            ID3D11Texture2D* texture;
            ~Unmap() { context.Unmap(texture, 0); }
        } unmap{context, staging.Get()};
        require(mapped.pData && mapped.RowPitch >= width * 4, "invalid mapped staging pitch");
        const auto* pixels = static_cast<const std::uint8_t*>(mapped.pData);
        std::vector<std::string> rows;
        for (UINT y = 0; y < height; ++y) {
            std::string row;
            for (UINT x = 0; x < width; ++x) {
                row.push_back(rgba(pixels + static_cast<size_t>(y) * mapped.RowPitch + x * 4));
            }
            rows.push_back(row);
        }
        return {join_rows(rows, false), join_rows(rows, true), mapped.RowPitch};
    }
};

int main() {
    try {
        const HMODULE dll = LoadLibraryExW(L"d3d11.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        require(system_module(dll, L"d3d11.dll"), "could not load identified System32 d3d11.dll");
        struct ReleaseDll { HMODULE handle; ~ReleaseDll() { FreeLibrary(handle); } } release{dll};
        using Create = decltype(&D3D11CreateDevice);
        const auto create = reinterpret_cast<Create>(GetProcAddress(dll, "D3D11CreateDevice"));
        require(create != nullptr, "D3D11CreateDevice not exported by System32");
        const D3D_FEATURE_LEVEL levels[] = {D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0};
        D3D_FEATURE_LEVEL feature = D3D_FEATURE_LEVEL_9_1;
        ComPtr<ID3D11Device> device;
        ComPtr<ID3D11DeviceContext> base;
        checked(create(nullptr, D3D_DRIVER_TYPE_WARP, nullptr, 0, levels, 2, D3D11_SDK_VERSION,
                       &device, &feature, &base), "create explicit D3D11 WARP device");
        ComPtr<ID3D11DeviceContext1> context;
        checked(base.As(&context), "query D3D11.1 ClearView context");
        ComPtr<IDXGIDevice> dxgi;
        checked(device.As(&dxgi), "query actual WARP DXGI device");
        ComPtr<IDXGIAdapter> adapter;
        checked(dxgi->GetAdapter(&adapter), "get actual WARP DXGI adapter");
        ComPtr<IDXGIAdapter1> adapter1;
        checked(adapter.As(&adapter1), "query DXGI descriptor");
        DXGI_ADAPTER_DESC1 desc = {};
        checked(adapter1->GetDesc1(&desc), "identify WARP DXGI adaptor");
        require((desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE) != 0, "DXGI did not identify a software adapter");
        require(system_module(GetModuleHandleW(L"dxgi.dll"), L"dxgi.dll"), "loaded DXGI not visible in System32");
        require(system_module(GetModuleHandleW(L"d3d10warp.dll"), L"d3d10warp.dll"),
                "approved System32 d3d10warp.dll not observed as the loaded WARP implementation");
        UINT format = 0;
        checked(device->CheckFormatSupport(DXGI_FORMAT_R8G8B8A8_UNORM, &format), "check actual RGBA target format");
        require((format & D3D11_FORMAT_SUPPORT_RENDER_TARGET) != 0, "RGBA target unsupported by WARP");

        Readback a;
        {
            Offscreen old(*device.Get(), *context.Get(), 5, 3);
            old.whole(Black);
            old.guest_rect(0, 0, 5, 1, Red);
            old.guest_rect(0, 2, 5, 1, Blue);
            old.guest_rect(1, 1, 2, 1, Green);
            old.guest_rect(4, 1, 1, 1, White);
            a = old.read();
        } // Release both old textures and view before making the different extent.
        Offscreen fresh(*device.Get(), *context.Get(), 3, 2);
        fresh.whole(Black); // No claim about uninitialized D3D texture bytes.
        const auto reset = fresh.read();
        fresh.whole(Blue);
        fresh.guest_rect(1, 0, 1, 2, White);
        fresh.guest_rect(2, 1, 1, 1, Green);
        const auto b = fresh.read();
        checked(device->GetDeviceRemovedReason(), "WARP device state after readback");

        std::cout << "api=Direct3D11\n"
                  << "driver=D3D_DRIVER_TYPE_WARP\n"
                  << "renderer=" << ordinary_adapter_name(desc.Description) << "\n"
                  << "adapter_flags=" << desc.Flags << "\n"
                  << "feature_level=0x" << std::hex << static_cast<unsigned>(feature) << std::dec << "\n"
                  << "system_modules=d3d11.dll,dxgi.dll,d3d10warp.dll\n"
                  << "format=DXGI_FORMAT_R8G8B8A8_UNORM\n"
                  << "first_pitch=" << a.row_pitch << "\n"
                  << "fresh_pitch=" << reset.row_pitch << "\n"
                  << "recreated_pitch=" << b.row_pitch << "\n"
                  << "first_d3d_rows=" << a.top_down << "\n"
                  << "first_guest_rows=" << a.guest_y << "\n"
                  << "fresh_clear_guest_rows=" << reset.guest_y << "\n"
                  << "recreated_d3d_rows=" << b.top_down << "\n"
                  << "recreated_guest_rows=" << b.guest_y << "\n";
        return 0;
    } catch (const std::exception& err) {
        std::cerr << "WARP blocked: " << err.what() << "\n";
        return 2;
    }
}
