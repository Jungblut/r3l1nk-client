use std::time::UNIX_EPOCH;

fn main() {
    embuild::espidf::sysenv::output();
    let now = UNIX_EPOCH.elapsed().unwrap().as_secs();
    println!("cargo:rustc-env=BUILD_TIME={now}");
}
