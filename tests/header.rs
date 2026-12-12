#[test]
fn header_is_generated_from_src() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let config = cbindgen::Config::from_file(format!("{dir}/cbindgen.toml")).unwrap();
    let changed = cbindgen::generate_with_config(dir, config)
        .unwrap()
        .write_to_file(format!("{dir}/nsgi.h"));
    assert!(
        !changed,
        "nsgi.h was stale: run `cargo test` and commit the regenerated file"
    );
}
