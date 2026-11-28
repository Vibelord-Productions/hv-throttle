//! The access recheck of a local-file mention (Wave 5, journey 4 of the VIBE-3720 slotting; lanes-drop,
//! with Rocket!'s and rocket-update's shape of 23 November 2026). It only narrows the read tool's path
//! guard: a path the guard admitted is refused here when it lies in a credential place of the person's
//! home, is not one regular file of this user, or has more than one name. Written before the module: these
//! tests are seen failing first, at their assertions, against a stub that admits everything.

use std::path::{Path, PathBuf};

use hv_contracts::local_file::{
    Bounds, BoundsError, CREDENTIAL_PLACES, Facts, HOME_FORMS_MAX, Identity, Kind,
    LocalFileRefusal, PATH_MAX_BYTES, PlaceKind, recheck,
};

const ME: u32 = 1000;

fn file(physical: &Path) -> Facts<'_> {
    Facts {
        physical,
        kind: Kind::File,
        uid: ME,
        nlink: 1,
        dev: 7,
        ino: 42,
        size: 1234,
    }
}

fn bounds<'a>(forms: &'a [&'a Path]) -> Bounds<'a> {
    Bounds::new(forms, ME).expect("valid bounds")
}

#[test]
fn one_regular_file_of_this_user_with_one_name_is_admitted_with_its_identity() {
    let forms = [Path::new("/home/ada")];
    let b = bounds(&forms);
    let path = Path::new("/home/ada/work/notes.md");
    assert_eq!(
        recheck(&b, &file(path)),
        Ok(Identity {
            dev: 7,
            ino: 42,
            size: 1234
        })
    );
}

#[test]
fn every_credential_place_is_refused_by_its_kind_under_each_home_form() {
    let forms = [Path::new("/home/ada"), Path::new("/data/users/ada")];
    let b = bounds(&forms);
    for home in forms {
        for place in CREDENTIAL_PLACES {
            let at = home.join(place.path);
            let mut paths = vec![at.clone()];
            if place.kind == PlaceKind::Folder {
                paths.push(at.join("inner"));
                paths.push(at.join("deeper").join("key"));
            }
            for path in paths {
                assert_eq!(
                    recheck(&b, &file(&path)),
                    Err(LocalFileRefusal::Credentials),
                    "{}",
                    path.display()
                );
            }
        }
    }
}

#[test]
fn a_credential_place_is_matched_with_its_case_folded_as_the_guard_does() {
    let forms = [Path::new("/home/ada")];
    let b = bounds(&forms);
    for path in [
        "/home/ada/.SSH/id_ed25519",
        "/home/ada/.Config/GCloud/credentials.db",
        "/home/ada/.NETRC",
        "/HOME/Ada/.aws/credentials",
    ] {
        assert_eq!(
            recheck(&b, &file(Path::new(path))),
            Err(LocalFileRefusal::Credentials),
            "{path}"
        );
    }
}

#[test]
fn a_neighbour_of_a_credential_place_is_not_refused_by_its_name() {
    let forms = [Path::new("/home/ada")];
    let b = bounds(&forms);
    for path in [
        "/home/ada/.sshx/notes",
        "/home/ada/.ssh-notes.md",
        "/home/ada/work/.ssh/readme.md",
        "/home/adam/.ssh/config",
        "/home/ada/.config/gcloud-notes.md",
    ] {
        assert!(
            recheck(&b, &file(Path::new(path))).is_ok(),
            "{path} is not a credential place"
        );
    }
}

#[test]
fn the_one_credential_list_is_the_union_of_the_drops_and_the_reads_grants() {
    // rocket-review's condition: the drop's seven places and the reads grant's eight folders, as one list
    // with each place's kind (Rocket!'s shape point): .kube and .docker whole, .netrc one file.
    let list: Vec<(&str, PlaceKind)> = CREDENTIAL_PLACES
        .iter()
        .map(|place| (place.path, place.kind))
        .collect();
    assert_eq!(
        list,
        [
            (".ssh", PlaceKind::Folder),
            (".gnupg", PlaceKind::Folder),
            (".aws", PlaceKind::Folder),
            (".azure", PlaceKind::Folder),
            (".kube", PlaceKind::Folder),
            (".docker", PlaceKind::Folder),
            (".config/gcloud", PlaceKind::Folder),
            (".config/gh", PlaceKind::Folder),
            (".netrc", PlaceKind::File),
        ]
    );
}

#[test]
fn a_file_place_is_that_one_file_and_no_neighbour_of_it() {
    let forms = [Path::new("/home/ada")];
    let b = bounds(&forms);
    assert_eq!(
        recheck(&b, &file(Path::new("/home/ada/.netrc"))),
        Err(LocalFileRefusal::Credentials)
    );
    for path in [
        "/home/ada/.netrc.bak",
        "/home/ada/old/.netrc",
        "/home/ada/.netrcs",
    ] {
        assert!(
            recheck(&b, &file(Path::new(path))).is_ok(),
            "{path} is not the listed file"
        );
    }
}

#[test]
fn a_link_a_folder_or_anything_but_a_regular_file_is_refused() {
    let forms = [Path::new("/home/ada")];
    let b = bounds(&forms);
    let path = Path::new("/home/ada/work/thing");
    for (kind, want) in [
        (Kind::Link, LocalFileRefusal::Link),
        (Kind::Folder, LocalFileRefusal::Folder),
        (Kind::Other, LocalFileRefusal::NotAFile),
    ] {
        let facts = Facts { kind, ..file(path) };
        assert_eq!(recheck(&b, &facts), Err(want), "{kind:?}");
    }
}

#[test]
fn another_users_file_and_a_file_of_more_than_one_name_are_refused() {
    let forms = [Path::new("/home/ada")];
    let b = bounds(&forms);
    let path = Path::new("/home/ada/work/shared.md");
    assert_eq!(
        recheck(
            &b,
            &Facts {
                uid: 0,
                ..file(path)
            }
        ),
        Err(LocalFileRefusal::OtherUser)
    );
    assert_eq!(
        recheck(
            &b,
            &Facts {
                nlink: 2,
                ..file(path)
            }
        ),
        Err(LocalFileRefusal::OtherNames)
    );
}

#[test]
fn a_workspace_that_is_the_home_still_refuses_its_credential_places() {
    // rocket-review's pre-read, item 2: the guard admits ~/.ssh when the workspace root is the home.
    let forms = [Path::new("/home/ada")];
    let b = bounds(&forms);
    assert_eq!(
        recheck(&b, &file(Path::new("/home/ada/.ssh/id_ed25519"))),
        Err(LocalFileRefusal::Credentials)
    );
    assert!(recheck(&b, &file(Path::new("/home/ada/notes.md"))).is_ok());
}

#[test]
fn a_link_in_the_workspace_to_a_credential_place_is_judged_on_its_resolved_path() {
    // rocket-review's pre-read, item 3: /home/ada/work/keys -> /home/ada/.ssh/id_ed25519. The facts carry the
    // guard's physical path, so the recheck sees the place the link leads to, never the link's own name.
    let forms = [Path::new("/home/ada")];
    let b = bounds(&forms);
    assert_eq!(
        recheck(&b, &file(Path::new("/home/ada/.ssh/id_ed25519"))),
        Err(LocalFileRefusal::Credentials)
    );
}

#[test]
fn a_home_reached_through_a_link_matches_in_both_its_forms() {
    // rocket-review's pre-read, item 4: /home is a link to /data/home; the caller gives both forms.
    let forms = [Path::new("/home/ada"), Path::new("/data/home/ada")];
    let b = bounds(&forms);
    for path in [
        "/home/ada/.gnupg/pubring.kbx",
        "/data/home/ada/.gnupg/pubring.kbx",
    ] {
        assert_eq!(
            recheck(&b, &file(Path::new(path))),
            Err(LocalFileRefusal::Credentials),
            "{path}"
        );
    }
}

#[test]
fn a_fifo_a_socket_or_a_device_is_not_a_file() {
    // rocket-review's pre-read, item 5: a FIFO would block the read that follows.
    let forms = [Path::new("/home/ada")];
    let b = bounds(&forms);
    let facts = Facts {
        kind: Kind::Other,
        ..file(Path::new("/home/ada/work/pipe"))
    };
    assert_eq!(recheck(&b, &facts), Err(LocalFileRefusal::NotAFile));
}

#[test]
fn a_credential_place_is_said_before_the_kind_and_the_owner() {
    let forms = [Path::new("/home/ada")];
    let b = bounds(&forms);
    let path = Path::new("/home/ada/.ssh");
    let facts = Facts {
        kind: Kind::Folder,
        uid: 0,
        nlink: 3,
        ..file(path)
    };
    assert_eq!(recheck(&b, &facts), Err(LocalFileRefusal::Credentials));
}

#[test]
fn a_path_that_is_not_absolute_is_refused_and_no_home_is_assumed_when_none_is_known() {
    let forms = [Path::new("/home/ada")];
    let b = bounds(&forms);
    assert_eq!(
        recheck(&b, &file(Path::new("work/notes.md"))),
        Err(LocalFileRefusal::NotFullPath)
    );
    // With no home known, no credential place is known: the guard's floor still holds.
    let none = Bounds::new(&[], ME).expect("no home is valid");
    assert!(recheck(&none, &file(Path::new("/home/ada/.ssh/id_ed25519"))).is_ok());
}

#[test]
fn bounds_hold_at_most_four_absolute_home_forms() {
    let five = [
        Path::new("/a"),
        Path::new("/b"),
        Path::new("/c"),
        Path::new("/d"),
        Path::new("/e"),
    ];
    assert_eq!(HOME_FORMS_MAX, 4);
    assert_eq!(
        Bounds::new(&five, ME).err(),
        Some(BoundsError::TooManyHomeForms)
    );
    assert!(Bounds::new(&five[..4], ME).is_ok());
    assert_eq!(
        Bounds::new(&[Path::new("home/ada")], ME).err(),
        Some(BoundsError::HomeNotAbsolute)
    );
}

#[test]
fn the_refusals_are_closed_and_tried_in_their_order() {
    // In-process only (integration's condition 3): no wire word. A new refusal breaks this match.
    for refusal in LocalFileRefusal::ALL {
        match refusal {
            LocalFileRefusal::NotFullPath
            | LocalFileRefusal::TooLong
            | LocalFileRefusal::Credentials
            | LocalFileRefusal::Link
            | LocalFileRefusal::Folder
            | LocalFileRefusal::NotAFile
            | LocalFileRefusal::OtherUser
            | LocalFileRefusal::OtherNames => {}
        }
    }
    assert_eq!(LocalFileRefusal::ALL.len(), 8);
}

#[test]
fn a_path_or_a_home_longer_than_the_bound_is_refused() {
    assert_eq!(PATH_MAX_BYTES, 4096);
    let forms = [Path::new("/home/ada")];
    let b = bounds(&forms);
    let long: PathBuf = Path::new("/home/ada/work").join("a".repeat(PATH_MAX_BYTES));
    assert_eq!(recheck(&b, &file(&long)), Err(LocalFileRefusal::TooLong));
    let at_bound: PathBuf = Path::new("/").join("a".repeat(PATH_MAX_BYTES - 1));
    assert!(recheck(&b, &file(&at_bound)).is_ok());
    let long_home: PathBuf = Path::new("/").join("h".repeat(PATH_MAX_BYTES));
    assert_eq!(
        Bounds::new(&[long_home.as_path()], ME).err(),
        Some(BoundsError::HomeTooLong)
    );
}
