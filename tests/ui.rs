use keerust::ui::*;
fn ordered(html: &str, labels: &[&str]) {
    let mut rest = html;
    for label in labels {
        rest = rest
            .split_once(label)
            .unwrap_or_else(|| panic!("missing or misplaced {label}"))
            .1;
    }
}
#[test]
fn menus_and_focus() {
    let mut w = Window::default();
    let html = w.render();
    assert!(!html.contains("Recent databases"));
    assert!(!Window::sample().render().contains("Clear history"));
    ordered(
        &html,
        &[
            ">Database<",
            "New database",
            "Open database",
            "Save database",
            "Save database as",
            "Close database",
            "Change master key",
            "Database settings",
            "Import KeePass 1 database",
            "Export to CSV file",
            "Repair database",
            "Quit",
            ">Entries<",
            "Add new entry",
            "Clone entry",
            "View/Edit entry",
            "Delete entry",
            "Copy username",
            "Copy password",
            "Copy attribute to clipboard",
            "Auto-Type username and password",
            "Open URL",
            "Find",
            ">Groups<",
            "Add new group",
            "Edit group",
            "Delete group",
            ">View<",
            "Show toolbar",
            ">Tools<",
            "Lock databases",
            "Settings",
            ">Help<",
            "About",
            "Welcome!",
        ],
    );
    assert!(!w.enabled("EntryEdit"));
    w.dispatch("Ctrl+O");
    ordered(
        &w.render(),
        &[
            "Enter master key",
            "checkPassword",
            "editPassword",
            "checkKeyFile",
            "comboKeyFile",
            "checkChallengeResponse",
            "comboChallengeResponse",
        ],
    );
    w.dispatch("Cancel");
    w.dispatch("DatabaseNew");
    ordered(
        &w.render(),
        &[
            "Enter password",
            "Repeat password",
            "KeeRust key file",
            "Challenge Response",
        ],
    );
}
#[test]
fn actions() {
    let mut w = Window::sample();
    assert!(!w.enabled("EntryEdit"));
    w.dispatch("Select");
    assert!(w.enabled("EntryEdit"));
    w.dispatch("Ctrl+E");
    ordered(
        &w.render(),
        &[
            ">Entry<",
            ">Advanced<",
            ">Icon<",
            ">Auto-Type<",
            ">Properties<",
            ">History<",
        ],
    );
    w.dispatch("OK");
    assert!(w.modified);
    w.dispatch("Ctrl+W");
    assert!(w.render().contains("Save changes?"));
    w.dispatch("Cancel");
    assert!(w.modified);
    w.dispatch("Ctrl+S");
    assert!(!w.modified);
    w.dispatch("Ctrl+F");
    assert!(!w.enabled("EntryNew"));
    w.dispatch("Ctrl+L");
    assert!(!w.enabled("EntryEdit"));
    assert!(!w.render().contains("Sample Entry"));
}
#[test]
fn offline_markup() {
    for action in [
        "Settings",
        "DatabaseOpen",
        "EntryEdit",
        "GroupNew",
        "ChangeMasterKey",
        "ChangeDatabaseSettings",
        "About",
        "Search",
        "Generator",
        "EntryContext",
        "GroupContext",
    ] {
        let mut w = Window::sample();
        w.dispatch("Select");
        w.dispatch(action);
        let page = w.render();
        for forbidden in [
            "https:",
            "http:",
            "src=",
            "href=",
            "ProtectedPassword",
            "secretpassword",
        ] {
            assert!(!page.contains(forbidden), "{action}: {forbidden}");
        }
    }
}
#[test]
fn sample_edits_and_lock() {
    let mut w = Window::sample();
    w.dispatch("Select");
    w.dispatch("Ctrl+K");
    w.dispatch("OK");
    assert_eq!(w.render().matches(">Sample Entry<").count(), 2);
    w.dispatch("Select");
    w.dispatch("Ctrl+D");
    w.dispatch("Cancel");
    assert_eq!(w.render().matches(">Sample Entry<").count(), 2);
    w.dispatch("Ctrl+D");
    w.dispatch("OK");
    assert_eq!(w.render().matches(">Sample Entry<").count(), 1);
    w.dispatch("Ctrl+N");
    w.set_name("Added & saved");
    w.dispatch("OK");
    assert!(w.render().contains("Added &#38; saved"));
    w.dispatch("GroupNew");
    w.set_name("Lab");
    w.dispatch("OK");
    assert!(w.render().contains(">Lab<"));
    w.dispatch("Toggle");
    assert!(!w.render().contains("role=\"toolbar\""));
    w.dispatch("Ctrl+L");
    w.dispatch("Discard");
    assert!(!w.render().contains("Added &#38; saved"));
    w.dispatch("Ctrl+O");
    w.dispatch("OK");
    assert!(w.render().contains("Unlock unavailable"));
}

#[test]
fn dialog_props_and_defaults() {
    let mut w = Window::sample();
    w.dispatch("DatabaseOpen");
    assert!(
        w.render()
            .contains(r#"id="comboChallengeResponse" disabled=true"#)
    );
    w.dispatch("Cancel");
    w.slots.push((2, "Test token".into()));
    for command in ["DatabaseOpen", "ChangeMasterKey"] {
        w.dispatch(command);
        assert!(
            w.render()
                .contains(r#"<option value="2">Test token</option>"#)
        );
        w.dispatch("Cancel");
    }
    for command in ["EntryNew", "GroupNew"] {
        w.dispatch(command);
        w.set_name("Draft name");
        assert!(w.render().contains(r#"value="Draft name""#));
        w.dispatch("Cancel");
    }
    w.dispatch("Generator");
    ordered(
        &w.render(),
        &[
            "sliderLength",
            "value=\"16\"",
            "spinBoxLength",
            "value=\"16\"",
        ],
    );
}

#[test]
fn storage_choices() {
    let mut w = Window::sample();
    w.dispatch("ChangeDatabaseSettings");
    let html = w.render();
    assert!(html.contains("Legacy 3.1") && html.contains("KDBX 4.0") && html.contains("KDBX 4.1"));
    w.dispatch("RQDBX");
    w.dispatch("128 MiB");
    let html = w.render();
    assert!(
        html.contains("RQDBX 1.0")
            && html.contains("Argon2id")
            && html.contains("512 MiB")
            && !html.contains("128 MiB")
    );
    w.dispatch("Cancel");
    w.dispatch("ChangeDatabaseSettings");
    assert!(w.render().contains("Transform rounds:"));
    w.dispatch("KDBX40");
    assert!(w.render().contains("Argon2id memory"));
    w.dispatch("KDBX41");
    w.dispatch("OK");
    assert!(w.render().contains("Save database as"));
    assert!(!w.modified);
}

#[test]
fn new_database_uses_rqdbx_without_suffix() {
    let mut w = Window::sample();
    w.dispatch("DatabaseNew");
    let html = w.render();
    assert!(html.contains("RQDBX 1.0") && html.contains("Argon2id"));
    assert!(html.contains("Personal.rqkey") && html.contains("without an extension"));
    assert!(!html.contains("Legacy 3.1") && !html.contains(".rqdbx") && !html.contains(".kdbx"));
    w.dispatch("Legacy");
    assert_eq!(w.render(), html);
    w.dispatch("Cancel");
    w.dispatch("DatabaseSaveAs");
    assert!(w.render().contains("Legacy 3.1"));
}

#[test]
fn bundled_artwork() {
    let mut w = Window::sample();
    w.dispatch("EntryNew");
    let html = w.render();
    assert_eq!(html.matches("role=\"listitem\"").count(), 69);
    assert!(html.contains("data:image/svg+xml;base64,"));
    assert!(html.contains("data:image/png;base64,"));
    let notices = keerust::icons::LICENSES;
    for name in [
        "Pictogrammers",
        "Icons8",
        "Apache License",
        "KeePassXC Team",
        "MIT License",
        "CC0 1.0",
    ] {
        assert!(notices.contains(name), "{name}");
    }
}
