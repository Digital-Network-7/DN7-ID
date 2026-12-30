fn main() {
    println!("cargo:rerun-if-changed=migrations");
    println!("cargo:rerun-if-changed=config/blocked-passwords.txt");
    println!("cargo:rerun-if-changed=deploy/init.sql");
}
