compile_error!(concat!(
    "this crate does not contain the oxidepath sources, because crates.io does not accept some of its dependencies.\n",
    "Install the prebuilt binary for Linux x86-64 or ARM64:\n",
    "  cargo binstall oxidepath@",
    env!("CARGO_PKG_VERSION"),
    "\nor build from source:\n",
    "  cargo install --git https://github.com/Fu021/Oxidepath --tag v",
    env!("CARGO_PKG_VERSION"),
    " --locked oxidepath",
));

fn main() {}
