//! The shipped profiles, built into the module, and loading an edited one.

use std::path::Path;
use tspu_core::{Policy, PolicyError};

/// Path under `profiles/` and contents of every shipped profile.
pub const SHIPPED: [(&str, &str); 18] = [
    ("tspu-2026-fixed.toml", include_str!("../../../profiles/tspu-2026-fixed.toml")),
    ("tspu-2026-mobile.toml", include_str!("../../../profiles/tspu-2026-mobile.toml")),
    ("datacenter-2026.toml", include_str!("../../../profiles/datacenter-2026.toml")),
    ("tspu-2022.toml", include_str!("../../../profiles/tspu-2022.toml")),
    ("community-2026.toml", include_str!("../../../profiles/community-2026.toml")),
    ("hello-cut-2026.toml", include_str!("../../../profiles/hello-cut-2026.toml")),
    ("fingerprint-2026.toml", include_str!("../../../profiles/fingerprint-2026.toml")),
    ("quic-sni-2023.toml", include_str!("../../../profiles/quic-sni-2023.toml")),
    ("throttle-2021.toml", include_str!("../../../profiles/throttle-2021.toml")),
    ("upload-shaping-2026.toml", include_str!("../../../profiles/upload-shaping-2026.toml")),
    ("daytime-throttle-2025.toml", include_str!("../../../profiles/daytime-throttle-2025.toml")),
    ("mobile-siberia-2026.toml", include_str!("../../../profiles/mobile-siberia-2026.toml")),
    ("whitelist-mobile.toml", include_str!("../../../profiles/whitelist-mobile.toml")),
    ("asymmetric-2022.toml", include_str!("../../../profiles/asymmetric-2022.toml")),
    ("faulty-link.toml", include_str!("../../../profiles/faulty-link.toml")),
    ("overload-2026.toml", include_str!("../../../profiles/overload-2026.toml")),
    ("base/tspu-2026.toml", include_str!("../../../profiles/base/tspu-2026.toml")),
    ("base/mobile-2026.toml", include_str!("../../../profiles/base/mobile-2026.toml")),
];

/// Loads `text` as the profile at `path`; the profiles it extends come from
/// the shipped set.
pub fn load(path: &str, text: &str) -> Result<Policy, PolicyError> {
    let own = Path::new(path);
    let read = |p: &Path| {
        if p == own {
            return Ok(text.to_owned());
        }
        SHIPPED
            .iter()
            .find(|(name, _)| Path::new(name) == p)
            .map(|(_, body)| (*body).to_owned())
            .ok_or_else(|| PolicyError::Invalid(format!("no shipped profile {}", p.display())))
    };
    Policy::load_with(own, &read)
}

#[cfg(test)]
mod tests {
    use super::SHIPPED;

    #[test]
    fn every_shipped_profile_is_built_in() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../profiles");
        let mut on_disk = Vec::new();
        for dir in ["", "base/"] {
            for entry in std::fs::read_dir(root.join(dir)).unwrap() {
                let name = entry.unwrap().file_name().into_string().unwrap();
                if std::path::Path::new(&name).extension().is_some_and(|e| e == "toml") {
                    on_disk.push(format!("{dir}{name}"));
                }
            }
        }
        on_disk.sort();
        let mut built: Vec<String> = SHIPPED.iter().map(|(n, _)| (*n).to_owned()).collect();
        built.sort();
        assert_eq!(built, on_disk);
        for (name, text) in SHIPPED {
            super::load(name, text).unwrap_or_else(|e| panic!("{name}: {e}"));
        }
    }
}
