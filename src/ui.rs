use crate::vault::{Format, Memory};
use dioxus::prelude::*;
mod forms;
use crate::icons;
use base64::{Engine, prelude::BASE64_STANDARD};
use forms::*;

fn icon(bytes: &[u8]) -> Element {
    let mime = if bytes.starts_with(b"\x89PNG") {
        "png"
    } else {
        "svg+xml"
    };
    let encoded = BASE64_STANDARD.encode(bytes);
    rsx! {span{class:"icon",aria_hidden:true,style:"background-image:url(data:image/{mime};base64,{encoded})"}}
}
use zeroize::{Zeroize, Zeroizing};

pub const SHORTCUTS: &[(&str, &str)] = &[
    ("DatabaseOpen", "Ctrl+O"),
    ("DatabaseSave", "Ctrl+S"),
    ("DatabaseSaveAs", "Ctrl+Shift+S"),
    ("DatabaseClose", "Ctrl+W"),
    ("LockDatabases", "Ctrl+L"),
    ("Quit", "Ctrl+Q"),
    ("Search", "Ctrl+F"),
    ("EntryNew", "Ctrl+N"),
    ("EntryEdit", "Ctrl+E"),
    ("EntryDelete", "Ctrl+D"),
    ("EntryClone", "Ctrl+K"),
    ("EntryCopyUsername", "Ctrl+B"),
    ("EntryCopyPassword", "Ctrl+C"),
    ("EntryAutoType", "Ctrl+V"),
    ("EntryOpenUrl", "Ctrl+U"),
    ("EntryCopyURL", "Ctrl+Alt+U"),
];
pub fn label(id: &str) -> &'static str {
    match id {
        "Quit" => "Quit",
        "About" => "About",
        "MemoryProtection" => "Flatpak and memory protection",
        "DatabaseOpen" => "Open database",
        "DatabaseSave" => "Save database",
        "DatabaseClose" => "Close database",
        "DatabaseNew" => "New database",
        "EntryNew" => "Add new entry",
        "EntryEdit" => "View/Edit entry",
        "EntryDelete" => "Delete entry",
        "GroupNew" => "Add new group",
        "GroupEdit" => "Edit group",
        "GroupDelete" => "Delete group",
        "DatabaseSaveAs" => "Save database as",
        "UpgradeRqdbx" => "Upgrade to RQDBX 1.0…",
        "ChangeMasterKey" => "Change master key",
        "ChangeDatabaseSettings" => "Database settings",
        "ImportKeePass1" => "Import KeePass 1 database",
        "EntryClone" => "Clone entry",
        "Search" => "Find",
        "EntryCopyUsername" => "Copy username",
        "EntryCopyPassword" => "Copy password",
        "Settings" => "Settings",
        "EntryAutoType" => "Auto-Type username and password",
        "EntryAutoTypeUsername" => "Auto-Type username",
        "EntryAutoTypePassword" => "Auto-Type password",
        "EntryAutoTypeCustom" => "Custom Auto-Type…",
        "EntryOpenUrl" => "Open URL",
        "LockDatabases" => "Lock databases",
        "GpgMaster" => "GPG Master",
        "RqkeyHide" => "RQKey Hide",
        "IntentAIOps (SSH Connection)" => "IntentAIOps (SSH Connection)",
        "EntryCopyTitle" => "Title",
        "EntryCopyURL" => "URL",
        "EntryCopyNotes" => "Notes",
        "ExportCsv" => "Export to CSV file",
        "RepairDatabase" => "Repair database",
        "Toggle" => "Show toolbar",
        "ClearClipboard" => "Clear clipboard",
        "Custom" => "Custom field",
        "Generator" => "Password Generator",
        "Confirm" => "Save changes?",
        _ => "",
    }
}
#[derive(Default, PartialEq)]
enum State {
    #[default]
    Closed,
    Locked,
    Sample,
}
#[derive(Default)]
pub struct Window {
    pub slots: Vec<(u8, String)>,
    format: Format,
    memory: Memory,
    state: State,
    selected: Option<usize>,
    titles: Vec<Zeroizing<String>>,
    groups: Vec<Zeroizing<String>>,
    draft: Zeroizing<String>,
    search: bool,
    hidden: bool,
    pub modified: bool,
    dialog: String,
    pending: String,
    subgroup: bool,
    context: String,
    status: String,
}
impl Window {
    pub fn sample() -> Self {
        Self {
            state: State::Sample,
            titles: vec![Zeroizing::new("Sample Entry".into())],
            groups: vec![Zeroizing::new("Internet".into())],
            ..Default::default()
        }
    }
    pub fn enabled(&self, id: &str) -> bool {
        let open = self.state == State::Sample;
        match id {
            "DatabaseNew" | "DatabaseOpen" | "Settings" | "About" | "Toggle" | "Quit"
            | "ImportKeePass1" | "RepairDatabase" => true,
            "DatabaseClose" => self.state != State::Closed,
            "EntryNew" => open && !self.search,
            "EntryClone" => open && self.selected.is_some() && !self.search,
            "EntryEdit" | "EntryDelete" => open && self.selected.is_some(),
            "GroupDelete" => open && self.subgroup,
            "EntryAutoType" | "EntryOpenUrl" | "Custom" => false,
            _ if id.starts_with("EntryCopy") => false,
            _ => open,
        }
    }
    pub fn set_name(&mut self, name: &str) {
        if matches!(
            self.dialog.as_str(),
            "EntryNew" | "EntryEdit" | "EntryClone" | "GroupNew" | "GroupEdit"
        ) {
            self.draft = Zeroizing::new(name.to_owned());
        }
    }
    pub fn dispatch(&mut self, command: &str) {
        let id = SHORTCUTS
            .iter()
            .find(|(_, k)| k.eq_ignore_ascii_case(command))
            .map_or(command, |s| s.0);
        if matches!(id, "Cancel" | "Escape") {
            self.dialog.clear();
            self.draft.zeroize();
            self.pending.clear();
            self.context.clear();
            return;
        }
        if self.dialog == "Confirm" && matches!(id, "Save" | "Discard") {
            self.modified = false;
            self.dialog.clear();
            let pending = std::mem::take(&mut self.pending);
            self.dispatch(&pending);
            return;
        }
        if matches!(
            self.dialog.as_str(),
            "ChangeDatabaseSettings" | "DatabaseSaveAs" | "DatabaseNew"
        ) {
            match id {
                "RQDBX" => {
                    self.format = Format::Rqdbx;
                    return;
                }
                "KDBX40" if self.dialog != "DatabaseNew" => {
                    self.format = Format::Kdbx40;
                    return;
                }
                "KDBX41" if self.dialog != "DatabaseNew" => {
                    self.format = Format::Kdbx41;
                    return;
                }
                "Legacy" if self.dialog != "DatabaseNew" => {
                    self.format = Format::Legacy;
                    return;
                }
                "64 MiB" => {
                    self.memory = Memory::MiB64;
                    return;
                }
                "128 MiB" => {
                    self.memory = Memory::MiB128;
                    return;
                }
                "256 MiB" => {
                    self.memory = Memory::MiB256;
                    return;
                }
                "OK" if self.dialog == "ChangeDatabaseSettings"
                    && matches!(self.format, Format::Rqdbx | Format::Kdbx40 | Format::Kdbx41) =>
                {
                    self.dialog = "DatabaseSaveAs".into();
                    return;
                }
                _ => {}
            }
        }
        if id == "OK" {
            match self.dialog.as_str() {
                "EntryNew"
                | "EntryEdit"
                | "EntryDelete"
                | "EntryClone"
                | "GroupNew"
                | "GroupEdit"
                | "GroupDelete"
                | "ChangeMasterKey"
                | "ChangeDatabaseSettings" => {
                    match self.dialog.as_str() {
                        "EntryNew" | "EntryClone" => {
                            self.titles.push(std::mem::take(&mut self.draft))
                        }
                        "EntryEdit" => {
                            let Some(title) = self.selected.and_then(|i| self.titles.get_mut(i))
                            else {
                                return;
                            };
                            *title = std::mem::take(&mut self.draft)
                        }
                        "EntryDelete" => {
                            let Some(i) = self.selected.filter(|&i| i < self.titles.len()) else {
                                return;
                            };
                            self.titles.remove(i);
                        }
                        "GroupNew" => self.groups.push(std::mem::take(&mut self.draft)),
                        "GroupEdit" if self.subgroup => {
                            self.groups[0] = std::mem::take(&mut self.draft)
                        }
                        "GroupDelete" => {
                            self.groups.remove(0);
                            self.subgroup = false;
                        }
                        _ => {}
                    }
                    self.modified = true;
                    self.selected = None;
                }
                "DatabaseOpen" | "DatabaseNew" | "ImportKeePass1" | "RepairDatabase" => {
                    self.status = crate::session::Request::Unlock
                        .run(|| {})
                        .err()
                        .map_or_else(|| "Unlock unavailable".to_owned(), |e| e.to_string());
                    return;
                }
                _ => {}
            }
            self.dialog.clear();
            self.draft.zeroize();
            return;
        }
        if !self.dialog.is_empty() || !self.enabled(id) {
            return;
        }
        self.context.clear();
        if matches!(
            id,
            "ChangeDatabaseSettings" | "DatabaseSaveAs" | "DatabaseNew"
        ) {
            self.format = if id == "DatabaseNew" {
                Format::Rqdbx
            } else {
                Format::Legacy
            };
            self.memory = Memory::default();
        }
        match id {
            "Toggle" => self.hidden = !self.hidden,
            "Select" => self.selected = (!self.titles.is_empty()).then_some(0),
            "Root" => {
                self.subgroup = false;
                self.selected = None;
            }
            "EntryEdit" | "EntryClone" => {
                let Some(title) = self.selected.and_then(|i| self.titles.get(i)) else {
                    return;
                };
                self.draft = title.clone();
                self.dialog = id.into();
            }
            "GroupEdit" => {
                self.draft = if self.subgroup {
                    self.groups[0].clone()
                } else {
                    Zeroizing::new("Root".into())
                };
                self.dialog = id.into();
            }
            "Subgroup" => {
                self.subgroup = !self.groups.is_empty();
                self.selected = None;
            }
            "EntryContext" | "GroupContext" => self.context = id.to_string(),
            "Search" => self.search = !self.search,
            "DatabaseSave" => {
                self.modified = false;
                self.status = "Sample saved".into();
            }
            "DatabaseClose" | "Quit" | "LockDatabases" if self.modified => {
                self.dialog = "Confirm".into();
                self.pending = id.into();
            }
            "DatabaseClose" | "Quit" | "LockDatabases" => {
                self.state = if id == "LockDatabases" {
                    State::Locked
                } else {
                    State::Closed
                };
                self.search = false;
                self.selected = None;
                self.subgroup = false;
                self.status.clear();
                self.titles.clear();
                self.groups.clear();
                self.draft.zeroize();
            }
            _ => self.dialog = id.to_string(),
        }
    }
    fn action(&self, id: &str) -> Element {
        let text = label(id);
        let shortcut = SHORTCUTS.iter().find(|s| s.0 == id).map_or("", |s| s.1);
        let reason = if self.enabled(id) {
            ""
        } else if id == "EntryOpenUrl" {
            "External URLs blocked"
        } else if id.starts_with("EntryCopy") || id == "Custom" {
            "Clipboard disabled"
        } else if id == "EntryAutoType" {
            "No verified keyboard session"
        } else {
            "Unavailable for this selection"
        };
        rsx! {button{disabled:!reason.is_empty(),title:"{reason}","data-action":"{id}",if let Some(svg)=icons::action(id) { {icon(svg)} } "{text}" if !shortcut.is_empty(){kbd{"{shortcut}"}}}}
    }
    fn entries_menu(&self) -> Element {
        rsx! {
            Menu { title: "Entries",
                {self.action("EntryNew")}
                {self.action("EntryClone")}
                {self.action("EntryEdit")}
                {self.action("EntryDelete")}
                {self.action("EntryCopyUsername")}
                {self.action("EntryCopyPassword")}
                Menu { title: "Copy attribute to clipboard",
                    {self.action("EntryCopyTitle")}
                    {self.action("EntryCopyURL")}
                    {self.action("EntryCopyNotes")}
                    hr {}
                    if self.selected.is_some() { {self.action("Custom")} }
                }
                {self.action("EntryAutoType")}
                {self.action("EntryOpenUrl")}
                {self.action("Search")}
            }
        }
    }

    fn groups_menu(&self) -> Element {
        rsx! {
            Menu { title: "Groups",
                {self.action("GroupNew")}
                {self.action("GroupEdit")}
                {self.action("GroupDelete")}
            }
        }
    }

    fn menu_bar(&self) -> Element {
        rsx! {
            nav { aria_label: "Main menu",
                Menu { title: "Database",
                    {self.action("DatabaseNew")}
                    {self.action("DatabaseOpen")}
                    {self.action("DatabaseSave")}
                    {self.action("DatabaseSaveAs")}
                    {self.action("DatabaseClose")}
                    hr {}
                    {self.action("ChangeMasterKey")}
                    {self.action("ChangeDatabaseSettings")}
                    hr {}
                    {self.action("ImportKeePass1")}
                    {self.action("ExportCsv")}
                    {self.action("RepairDatabase")}
                    hr {}
                    {self.action("Quit")}
                }
                {self.entries_menu()}
                {self.groups_menu()}
                Menu { title: "View", {self.action("Toggle")} }
                Menu { title: "Tools",
                    {self.action("GpgMaster")}
                    {self.action("LockDatabases")}
                    {self.action("Settings")}
                }
                Menu { title: "Help", {self.action("About")} }
            }
        }
    }

    fn toolbar(&self) -> Element {
        rsx! {
            div { role: "toolbar",
                {self.action("DatabaseOpen")}
                {self.action("DatabaseSave")}
                hr {}
                {self.action("EntryNew")}
                {self.action("EntryEdit")}
                {self.action("EntryDelete")}
                hr {}
                {self.action("EntryCopyUsername")}
                {self.action("EntryCopyPassword")}
                hr {}
                {self.action("LockDatabases")}
                {self.action("Search")}
            }
        }
    }
    pub fn render(&self) -> String {
        let status = &self.status;
        let page = rsx! {
            style { {include_str!("style.css")} }
            main {
                {self.menu_bar()}
                if !self.hidden && self.state != State::Closed {
                    {self.toolbar()}
                }
                if self.state == State::Closed {
                    div { class: "welcome", "Welcome!" }
                } else {
                    div { role: "tablist",
                        button { role: "tab",
                            "Example"
                            if self.modified { "*" }
                            if self.state == State::Locked { " [Locked]" }
                        }
                    }
                    if self.state == State::Locked {
                        UnlockForm { slots: self.slots.clone() }
                    } else {
                        section {
                            aside { aria_label: "Groups",
                                button { "data-action": "Root", {icon(icons::DATABASE[48])} "Root" }
                                for group in &self.groups {
                                    button { "data-action": "Subgroup", {icon(icons::DATABASE[48])} "{group.as_str()}" }
                                }
                            }
                            table {
                                thead {
                                    tr {
                                        if self.search { th { "Group" } }
                                        th { "Title" }
                                        th { "Username" }
                                        th { "URL" }
                                    }
                                }
                                tbody {
                                    for (i, title) in self.titles.iter().enumerate() {
                                        tr { aria_selected: self.selected == Some(i), "data-action": "Select",
                                            if self.search { td { "Root" } }
                                            td { button { {icon(icons::DATABASE[0])} "{title.as_str()}" } }
                                            td { "User Name" }
                                            td { "example.invalid" }
                                        }
                                    }
                                }
                            }
                        }
                        if self.search { SearchBar {} }
                        if self.context == "EntryContext" { {self.entries_menu()} }
                        if self.context == "GroupContext" { {self.groups_menu()} }
                    }
                }
                if !self.dialog.is_empty() {
                    dialog { open: true,
                        h2 { "{label(&self.dialog)}" }
                        if self.dialog == "Confirm" {
                            button { "Save" }
                            button { "Discard" }
                        } else {
                            if matches!(self.dialog.as_str(),"ChangeDatabaseSettings"|"DatabaseSaveAs"|"DatabaseNew") {
                                StorageSettings { format: self.format, memory: self.memory, creating: self.dialog == "DatabaseNew" }
                            }
                            {pages(&self.dialog, &self.slots, &self.draft)}
                            button { "OK" }
                        }
                        button { "Cancel" }
                    }
                }
                footer { role: "status", "{status}" }
            }
        };
        dioxus_ssr::render_element(page)
    }
}

#[component]
fn Menu(title: &'static str, children: Element) -> Element {
    rsx! {
        details {
            summary { "{title}" }
            div { class: "popup", {children} }
        }
    }
}

fn pages(id: &str, slots: &[(u8, String)], draft: &Zeroizing<String>) -> Element {
    match id {
        "DatabaseOpen" | "ImportKeePass1" | "RepairDatabase" => {
            rsx! { UnlockForm { slots: slots.to_vec() } }
        }
        "DatabaseNew" | "ChangeMasterKey" => rsx! { MasterKeyForm { slots: slots.to_vec() } },
        "ChangeDatabaseSettings" => rsx! { DatabaseSettings {} },
        "Settings" => rsx! {
            details { open: true, summary { "General" } GeneralSettings {} }
            details { summary { "Security" } SecuritySettings {} }
            details { summary { "Clipboard" }
                label { "Clear clipboard after (seconds)" input { r#type: "number", min: 1, max: 300, value: "10" } }
            }
            details { summary { "Auto-Type" }
                label { input { r#type: "checkbox" } "Press Tab before Auto-Type" }
                label { "Delay per key (milliseconds)" input { r#type: "number", min: 0, max: 250, value: "0" } }
            }
            details { summary { "Generator" }
                label { "Password length" input { r#type: "number", min: 12, max: 128, value: "24" } }
                label { input { r#type: "checkbox", checked: true } "Include special characters in generated passwords" }
            }
            details { summary { "Tools" }
                label { input { r#type: "checkbox" } "Hide IntentAIOps from Tools" }
                label { input { r#type: "checkbox" } "Hide GPG Master from Tools" }
                label { input { r#type: "checkbox" } "Hide RQKey Hide from Tools" }
            }
            details { summary { "File Limits" }
                for (name, limit) in crate::vault::FILE_TYPES.iter().zip(crate::vault::DEFAULT_LIMITS) {
                    label { "{name}" input { r#type: "number", min: 1, max: crate::vault::MAX_MB as i32, value: "{limit}" } " MB" }
                }
                label { "GPG Master" input { r#type: "number", min: 1, max: crate::vault::MAX_MB as i32, value: "100" } " MB" }
            }
        },
        "EntryEdit" | "EntryNew" | "EntryClone" => rsx! {
            details { open: true, summary { "Entry" } EntryFields { draft: draft.clone() } }
            details { summary { "Advanced" } AdvancedFields {} }
            details { summary { "Icon" } IconPicker {} }
            details { summary { "Auto-Type" } AutoTypeSettings {} }
            details { summary { "Properties" } Properties {} }
            details { summary { "History" } History {} }
        },
        "GroupNew" | "GroupEdit" => rsx! {
            details { open: true, summary { "Group" } GroupFields { draft: draft.clone() } }
            details { summary { "Icon" } IconPicker {} }
            details { summary { "Properties" } Properties {} }
        },
        "Generator" => rsx! { PasswordGenerator {} },
        "EntryDelete" => rsx! { p { "Delete entry?" } },
        "GroupDelete" => rsx! { p { "Delete group?" } },
        "About" => {
            let logo = BASE64_STANDARD.encode(icons::LOGO);
            let version = env!("CARGO_PKG_VERSION");
            rsx! {
                div { style: "text-align: center",
                    span {
                        aria_hidden: true,
                        style: "display:inline-block;width:96px;height:96px;background:center / contain no-repeat url(data:image/png;base64,{logo})",
                    }
                    h2 { "KeeRust {version}" }
                    p { "Inspired by KeePassX and gpg4usb." }
                    p { "Copyright (C) 2026 Eugene Gusev <admin@hda.me>" }
                    details {
                        summary { "License" }
                        p { "Original code under GPLv2 or GPLv3. Desktop distribution under GPLv3." }
                        p { "Run " code { "keerust --licenses" } " for full terms and credits." }
                    }
                }
            }
        }
        "ExportCsv" | "DatabaseSaveAs" => rsx! {
            if id == "DatabaseSaveAs" { p { "KeeRust saves the name exactly as entered. No extension is added." } }
            label { "File name" input { disabled: true, title: "File operations require a worker" } }
        },
        _ => rsx! {},
    }
}
