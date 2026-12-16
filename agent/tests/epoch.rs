//! The persisted node epoch (NL-19).

use std::fs;
use std::path::PathBuf;

use opengoip_agent::epoch;

fn fresh(name: &str) -> PathBuf {
    let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("epoch").join(name);
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).unwrap();
    directory.join("node.epoch")
}

#[test]
fn every_start_takes_the_next_epoch_and_commits_it() {
    let path = fresh("advance");
    assert_eq!(epoch::advance(&path).unwrap(), 1);
    assert_eq!(epoch::advance(&path).unwrap(), 2);
    assert_eq!(fs::read_to_string(&path).unwrap(), "2\n");
    fs::write(&path, "41\n").unwrap();
    assert_eq!(epoch::advance(&path).unwrap(), 42);
    assert_eq!(fs::read_to_string(&path).unwrap(), "42\n");
    let staged = path.with_file_name("node.epoch.next");
    assert!(!staged.exists(), "the staged file was renamed into place");
}

#[test]
fn a_node_that_cannot_tell_its_epoch_does_not_start() {
    let path = fresh("broken");
    for content in ["", "seven\n", "-1\n", "4294967296\n"] {
        fs::write(&path, content).unwrap();
        assert!(epoch::advance(&path).is_err(), "{content:?}");
        assert_eq!(fs::read_to_string(&path).unwrap(), content, "left as it was");
    }
    fs::write(&path, format!("{}\n", u32::MAX)).unwrap();
    assert!(epoch::advance(&path).is_err(), "an epoch is never reused");
    let missing_directory = fresh("missing").with_file_name("gone").join("node.epoch");
    assert!(epoch::advance(&missing_directory).is_err());
}
