//! Skrypty przepisu obrazu, które nie potrzebują Dockera (image/clone.sh, image/check.sh,
//! image/tree.sh), na prawdziwych repozytoriach git w katalogach tymczasowych: klon w commicie
//! z image/sources, odmowa innego commitu, sprawdzenie checkoutów i drzewo budowy z samych źródeł.
//! Obie budowy obrazu przepisem sprawdza krok e2e-cell-image heavy.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Ścieżka źródła w workspace'ie, którą image/sources komórki testów wymienia.
const SOURCE: &str = "libs/src";
/// Ścieżka komórki w workspace'ie.
const CELL: &str = "core/cell";

/// git w katalogu dir; kończy test, gdy się nie uda.
fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@t"])
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "git {args:?}: {output:?}");

    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

/// Świat testu: repozytorium źródła z dwoma commitami w `from/libs/src` i komórka ze skryptami
/// przepisu, której image/sources wymienia pierwszy z nich.
struct World {
    root: tempfile::TempDir,
    first: String,
    second: String,
}

impl World {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("from").join(SOURCE);
        fs::create_dir_all(source.join("crate")).unwrap();
        git(&source, &["init", "--quiet"]);
        let mut commits = Vec::new();
        for content in ["one", "two"] {
            fs::write(source.join("crate/lib.rs"), content).unwrap();
            git(&source, &["add", "."]);
            git(&source, &["commit", "--quiet", "-m", content]);
            commits.push(git(&source, &["rev-parse", "HEAD"]));
        }

        let cell = root.path().join("cell");
        fs::create_dir_all(cell.join("image/workspace")).unwrap();
        fs::create_dir_all(cell.join("src")).unwrap();
        fs::write(cell.join("src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(cell.join("image/workspace/Cargo.toml"), "[workspace]\n").unwrap();
        let recipe = Path::new(env!("CARGO_MANIFEST_DIR")).join("image");
        for script in ["clone.sh", "check.sh", "tree.sh"] {
            fs::copy(recipe.join(script), cell.join("image").join(script)).unwrap();
        }

        let world = World {
            root,
            first: commits[0].clone(),
            second: commits[1].clone(),
        };
        world.sources(&world.first, true);
        world
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    /// Pisze image/sources komórki ze źródłem w commicie commit; bez newline bez końca linii.
    fn sources(&self, commit: &str, newline: bool) {
        let end = if newline { "\n" } else { "" };
        fs::write(
            self.path("cell/image/sources"),
            format!("# źródła\ncell {CELL}\nsource {SOURCE} https://example.invalid/src.git {commit}{end}"),
        )
        .unwrap();
    }

    fn script(&self, name: &str, args: &[&Path]) -> Output {
        Command::new("sh")
            .arg(self.path("cell/image").join(name))
            .args(args)
            .env("HOME", self.root.path())
            .output()
            .unwrap()
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn a_clone_of_a_source_is_at_its_commit_and_passes_the_check() {
    let world = World::new();
    let sources = world.path("sources");
    let cloned = world.script("clone.sh", &[&sources, &world.path("from")]);
    assert!(cloned.status.success(), "{}", stderr(&cloned));
    assert_eq!(
        git(&sources.join(SOURCE), &["rev-parse", "HEAD"]),
        world.first
    );
    assert_eq!(
        fs::read_to_string(sources.join(SOURCE).join("crate/lib.rs")).unwrap(),
        "one"
    );

    let checked = world.script("check.sh", &[&sources]);
    assert!(checked.status.success(), "{}", stderr(&checked));
}

#[test]
fn the_last_line_of_the_sources_counts_without_a_newline() {
    let world = World::new();
    world.sources(&world.first, false);
    let sources = world.path("sources");
    let cloned = world.script("clone.sh", &[&sources, &world.path("from")]);
    assert!(cloned.status.success(), "{}", stderr(&cloned));
    assert!(sources.join(SOURCE).join("crate/lib.rs").exists());
}

#[test]
fn a_commit_the_source_does_not_have_stops_the_clone() {
    let world = World::new();
    world.sources(&"0".repeat(40), true);
    let cloned = world.script("clone.sh", &[&world.path("sources"), &world.path("from")]);
    assert!(!cloned.status.success());
}

#[test]
fn a_commit_that_is_not_full_stops_the_clone() {
    let world = World::new();
    world.sources(&world.first[..12], true);
    let cloned = world.script("clone.sh", &[&world.path("sources"), &world.path("from")]);
    assert!(!cloned.status.success());
    assert!(
        stderr(&cloned).contains("not a full commit"),
        "{}",
        stderr(&cloned)
    );
}

#[test]
fn the_check_refuses_a_checkout_at_another_commit_or_with_changes() {
    let world = World::new();
    let sources = world.path("sources");
    let cloned = world.script("clone.sh", &[&sources, &world.path("from")]);
    assert!(cloned.status.success(), "{}", stderr(&cloned));
    let source = sources.join(SOURCE);

    fs::write(source.join("new"), "x").unwrap();
    let untracked = world.script("check.sh", &[&sources]);
    assert!(!untracked.status.success());
    assert!(
        stderr(&untracked).contains("not committed"),
        "{}",
        stderr(&untracked)
    );
    fs::remove_file(source.join("new")).unwrap();

    fs::write(source.join("crate/lib.rs"), "changed").unwrap();
    let changed = world.script("check.sh", &[&sources]);
    assert!(!changed.status.success());
    git(&source, &["checkout", "--quiet", "--", "."]);

    git(&source, &["checkout", "--quiet", "--detach", &world.second]);
    let other = world.script("check.sh", &[&sources]);
    assert!(!other.status.success());
    assert!(stderr(&other).contains(&world.first), "{}", stderr(&other));
}

#[test]
fn the_check_takes_a_snapshot_without_git_and_refuses_a_missing_source() {
    let world = World::new();
    let snapshot = world.path("snapshot");
    fs::create_dir_all(snapshot.join(SOURCE)).unwrap();
    let taken = world.script("check.sh", &[&snapshot]);
    assert!(taken.status.success(), "{}", stderr(&taken));

    let missing = world.script("check.sh", &[&world.path("nothing")]);
    assert!(!missing.status.success());
    assert!(
        stderr(&missing).contains("which is not in"),
        "{}",
        stderr(&missing)
    );
}

#[test]
fn the_tree_has_the_sources_the_cell_and_the_copy_of_the_root_alone() {
    let world = World::new();
    let sources = world.path("sources");
    let cloned = world.script("clone.sh", &[&sources, &world.path("from")]);
    assert!(cloned.status.success(), "{}", stderr(&cloned));
    // Coś poza image/sources w katalogu źródeł nie trafia do drzewa.
    fs::create_dir_all(sources.join("libs/other")).unwrap();
    fs::write(sources.join("libs/other/file"), "x").unwrap();
    fs::create_dir_all(sources.join(SOURCE).join("target")).unwrap();

    let tree = world.path("tree");
    let built = world.script("tree.sh", &[&sources, &world.path("cell"), &tree]);
    assert!(built.status.success(), "{}", stderr(&built));
    assert_eq!(String::from_utf8_lossy(&built.stdout).trim(), CELL);
    assert_eq!(
        fs::read_to_string(tree.join("Cargo.toml")).unwrap(),
        "[workspace]\n"
    );
    assert!(tree.join(SOURCE).join("crate/lib.rs").exists());
    assert!(tree.join(CELL).join("src/main.rs").exists());
    assert!(!tree.join(SOURCE).join(".git").exists());
    assert!(!tree.join(SOURCE).join("target").exists());
    assert!(!tree.join("libs/other").exists());
}

#[test]
fn the_tree_stops_without_a_source() {
    let world = World::new();
    let empty = world.path("empty");
    fs::create_dir_all(&empty).unwrap();
    let built = world.script(
        "tree.sh",
        &[&empty, &world.path("cell"), &world.path("tree")],
    );
    assert!(!built.status.success());
    assert!(
        stderr(&built).contains("which is not in"),
        "{}",
        stderr(&built)
    );
}

#[test]
fn the_tree_stops_on_a_file_it_cannot_read() {
    use std::os::unix::fs::PermissionsExt;

    // Root czyta każdy plik, więc odmowy odczytu nie ma czym sprawdzić.
    let id = Command::new("id").arg("-u").output().unwrap();
    if String::from_utf8_lossy(&id.stdout).trim() == "0" {
        return;
    }

    let world = World::new();
    let snapshot = world.path("snapshot");
    fs::create_dir_all(snapshot.join(SOURCE)).unwrap();
    let hidden = snapshot.join(SOURCE).join("hidden");
    fs::write(&hidden, "x").unwrap();
    fs::set_permissions(&hidden, fs::Permissions::from_mode(0o000)).unwrap();

    let built = world.script(
        "tree.sh",
        &[&snapshot, &world.path("cell"), &world.path("tree")],
    );
    fs::set_permissions(&hidden, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(!built.status.success(), "{}", stderr(&built));
}
