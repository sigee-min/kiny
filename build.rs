//! The dashboard is built with npm and then embedded, see src/portal.rs.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=web/dist/index.html");
    if !std::path::Path::new("web/dist/index.html").exists() {
        println!("cargo:warning=The dashboard isn't built. Run: npm --prefix web ci && npm --prefix web run build");
    }
}
