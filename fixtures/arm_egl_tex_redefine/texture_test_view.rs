//! Read-only diagnostics built into the owned fixture test, never release code.
use super::*;

impl GuestGlesContext {
    pub(crate) fn texture_test_params(&self, id: u32) -> TextureParams {
        self.textures.get(&id).expect("texture exists").params
    }
}
