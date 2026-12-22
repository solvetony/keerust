use dioxus::prelude::*;
use zeroize::Zeroizing;

#[component]
pub(super) fn UnlockForm(slots: Vec<(u8, String)>) -> Element {
    rsx! {
        fieldset {
            label { "Enter master key" }
            label { }
            label {
                input { id: "checkPassword", r#type: "checkbox", checked: true, tabindex: "1", }
                "Password:"
            }
            input { id: "editPassword", r#type: "password", disabled: true, tabindex: "2", aria_label: "editPassword", }
            button { id: "buttonTogglePassword", tabindex: "3", aria_label: "buttonTogglePassword", }
            label {
                input { id: "checkKeyFile", r#type: "checkbox", tabindex: "4", }
                "KeeRust key file:"
            }
            select { id: "comboKeyFile", tabindex: "5", aria_label: "comboKeyFile", }
            button { id: "buttonBrowseFile", tabindex: "6", aria_label: "buttonBrowseFile", "Browse" }
            label {
                input { id: "checkChallengeResponse", r#type: "checkbox", disabled: slots.is_empty(), tabindex: "0", }
                "Challenge Response:"
            }
            select { id: "comboChallengeResponse", disabled: slots.is_empty(), tabindex: "0", aria_label: "comboChallengeResponse",
                for (slot, name) in &slots {
                    option { value: "{slot}", "{name}" }
                }
            }
        }
    }
}

#[component]
pub(super) fn MasterKeyForm(slots: Vec<(u8, String)>) -> Element {
    rsx! {
        fieldset {
            label { }
            label {
                input { id: "passwordGroup", r#type: "checkbox", checked: true, }
                "Password"
            }
            label { "Enter password:" }
            input { id: "enterPasswordEdit", r#type: "password", disabled: true, tabindex: "2", aria_label: "enterPasswordEdit", }
            button { id: "togglePasswordButton", tabindex: "4", aria_label: "togglePasswordButton", }
            label { "Repeat password:" }
            input { id: "repeatPasswordEdit", r#type: "password", disabled: true, tabindex: "3", aria_label: "repeatPasswordEdit", }
            label {
                input { id: "keyFileGroup", r#type: "checkbox", }
                "KeeRust key file"
            }
            select { id: "keyFileCombo", tabindex: "6", aria_label: "keyFileCombo", }
            button { id: "browseKeyFileButton", tabindex: "7", aria_label: "browseKeyFileButton", "Browse" }
            button { id: "createKeyFileButton", tabindex: "8", aria_label: "createKeyFileButton", "Create" }
            label {
                input { id: "challengeResponseGroup", r#type: "checkbox", disabled: slots.is_empty(), }
                "Challenge Response"
            }
            label { "Challenge Response:" }
            select { id: "challengeResponseCombo", disabled: slots.is_empty(), tabindex: "0", aria_label: "challengeResponseCombo",
                for (slot, name) in &slots {
                    option { value: "{slot}", "{name}" }
                }
            }
        }
    }
}

#[component]
pub(super) fn DatabaseSettings() -> Element {
    rsx! {
        fieldset {
            label { "Database name:" }
            input { id: "dbNameEdit", r#type: "text", tabindex: "1", aria_label: "dbNameEdit", }
            label { "Database description:" }
            input { id: "dbDescriptionEdit", r#type: "text", tabindex: "2", aria_label: "dbDescriptionEdit", }
            label { "Default username:" }
            input { id: "defaultUsernameEdit", r#type: "text", tabindex: "5", aria_label: "defaultUsernameEdit", }
            label { "Use recycle bin:" }
            label {
                input { id: "recycleBinEnabledCheckBox", r#type: "checkbox", tabindex: "6", }
            }
            label {
                input { id: "historyMaxItemsCheckBox", r#type: "checkbox", tabindex: "7", }
                "Max. history items:"
            }
            input { id: "historyMaxItemsSpinBox", r#type: "number", tabindex: "8", aria_label: "historyMaxItemsSpinBox", }
            label {
                input { id: "historyMaxSizeCheckBox", r#type: "checkbox", tabindex: "9", }
                "Max. history size:"
            }
            input { id: "historyMaxSizeSpinBox", r#type: "number", tabindex: "10", aria_label: "historyMaxSizeSpinBox", }
        }
    }
}

#[component]
pub(super) fn GeneralSettings() -> Element {
    rsx! {
        fieldset {
            label { input { r#type: "checkbox", checked: true } "Show toolbar" }
            label { input { r#type: "checkbox", checked: true } "Show group column in entry list" }
            label { input { r#type: "checkbox" } "Search only when I press Enter" }
        }
    }
}

#[component]
pub(super) fn SecuritySettings() -> Element {
    rsx! {
        fieldset {
            label { input { r#type: "checkbox" } "Lock all databases when the monitored YubiKey is removed" }
            label { input { r#type: "checkbox" } "Save an encrypted backup before upgrading to RQDBX" }
            label { "Lock after inactivity (seconds)" input { r#type: "number", min: 5, max: 3600, value: "300" } }
            label { "Maximum session (minutes, 0 disables)" input { r#type: "number", min: 0, max: 1440, value: "0" } }
            label { "Hide revealed passwords after (seconds)" input { r#type: "number", min: 1, max: 120, value: "15" } }
        }
    }
}

#[component]
pub(super) fn EntryFields(draft: Zeroizing<String>) -> Element {
    rsx! {
        fieldset {
            label { "Title:" }
            input { id: "titleEdit", r#type: "text", tabindex: "1", aria_label: "titleEdit", value: "{draft.as_str()}", }
            label { "Username:" }
            input { id: "usernameEdit", r#type: "text", tabindex: "2", aria_label: "usernameEdit", }
            label { "Password:" }
            input { id: "passwordEdit", r#type: "password", disabled: true, tabindex: "3", aria_label: "passwordEdit", }
            button { id: "togglePasswordButton", tabindex: "5", aria_label: "togglePasswordButton", }
            label { "Repeat:" }
            input { id: "passwordRepeatEdit", r#type: "password", disabled: true, tabindex: "4", aria_label: "passwordRepeatEdit", }
            button { id: "tooglePasswordGeneratorButton", tabindex: "6", aria_label: "tooglePasswordGeneratorButton", "Gen." }
            label { "URL:" }
            input { id: "urlEdit", r#type: "text", tabindex: "7", aria_label: "urlEdit", }
            label {
                input { id: "expireCheck", r#type: "checkbox", tabindex: "8", }
                "Expires"
            }
            input { id: "expireDatePicker", r#type: "text", disabled: true, tabindex: "9", aria_label: "expireDatePicker", }
            button { id: "expirePresets", tabindex: "10", aria_label: "expirePresets", "Presets" }
            label { "Notes:" }
            input { id: "notesEdit", r#type: "text", tabindex: "11", aria_label: "notesEdit", }
        }
    }
}

#[component]
pub(super) fn AdvancedFields() -> Element {
    rsx! {
        fieldset {
            label { "Additional attributes" }
            input { id: "attributesEdit", r#type: "text", disabled: true, tabindex: "2", aria_label: "attributesEdit", }
            button { id: "addAttributeButton", tabindex: "3", aria_label: "addAttributeButton", "Add" }
            button { id: "editAttributeButton", disabled: true, tabindex: "4", aria_label: "editAttributeButton", "Edit" }
            button { id: "removeAttributeButton", disabled: true, tabindex: "5", aria_label: "removeAttributeButton", "Remove" }
            label { "Attachments" }
            div { role: "list", aria_label: "attachmentsView", }
            button { id: "addAttachmentButton", tabindex: "7", aria_label: "addAttachmentButton", "Add" }
            button { id: "removeAttachmentButton", disabled: true, tabindex: "8", aria_label: "removeAttachmentButton", "Remove" }
            button { id: "openAttachmentButton", disabled: true, tabindex: "0", aria_label: "openAttachmentButton", "Open" }
            button { id: "saveAttachmentButton", disabled: true, tabindex: "9", aria_label: "saveAttachmentButton", "Save" }
        }
    }
}

#[component]
pub(super) fn IconPicker() -> Element {
    rsx! {
        fieldset {
            label {
                input { id: "defaultIconsRadio", r#type: "radio", tabindex: "1", }
                "Use default icon"
            }
            div { role: "list", aria_label: "defaultIconsView", class:"icon-picker",
                    for (n,bytes) in crate::icons::DATABASE.iter().enumerate(){
                        span {role:"listitem",title:"Icon {n}",{super::icon(bytes)}}
                    }
                }
            label {
                input { id: "customIconsRadio", r#type: "radio", tabindex: "3", }
                "Use custom icon"
            }
            div { role: "list", aria_label: "customIconsView", }
            button { id: "addButton", tabindex: "5", aria_label: "addButton", "Add custom icon" }
            button { id: "deleteButton", tabindex: "6", aria_label: "deleteButton", "Delete custom icon" }
        }
    }
}

#[component]
pub(super) fn AutoTypeSettings() -> Element {
    rsx! {
        fieldset {
            label {
                input { id: "enableButton", r#type: "checkbox", tabindex: "1", }
                "Enable Auto-Type for this entry"
            }
            label {
                input { id: "inheritSequenceButton", r#type: "radio", tabindex: "2", }
                "Inherit default Auto-Type sequence from the group"
            }
            label {
                input { id: "customSequenceButton", r#type: "radio", tabindex: "3", }
                "Use custom Auto-Type sequence:"
            }
            input { id: "sequenceEdit", r#type: "text", disabled: true, tabindex: "4", aria_label: "sequenceEdit", }
            div { role: "list", aria_label: "assocView", }
            button { id: "assocAddButton", disabled: true, tabindex: "10", aria_label: "assocAddButton", "+" }
            button { id: "assocRemoveButton", disabled: true, tabindex: "11", aria_label: "assocRemoveButton", "-" }
            label { "Window title:" }
            label {
                input { id: "defaultWindowSequenceButton", r#type: "radio", tabindex: "7", }
                "Use default sequence"
            }
            label {
                input { id: "customWindowSequenceButton", r#type: "radio", tabindex: "8", }
                "Set custom sequence:"
            }
            input { id: "windowSequenceEdit", r#type: "text", disabled: true, tabindex: "9", aria_label: "windowSequenceEdit", }
        }
    }
}

#[component]
pub(super) fn Properties() -> Element {
    rsx! {
        fieldset {
            label { "Created:" }
            input { id: "createdEdit", r#type: "text", tabindex: "1", aria_label: "createdEdit", }
            label { "Modified:" }
            input { id: "modifiedEdit", r#type: "text", tabindex: "2", aria_label: "modifiedEdit", }
            label { "Accessed:" }
            input { id: "accessedEdit", r#type: "text", tabindex: "3", aria_label: "accessedEdit", }
            label { "Uuid:" }
            input { id: "uuidEdit", r#type: "text", tabindex: "4", aria_label: "uuidEdit", }
        }
    }
}

#[component]
pub(super) fn History() -> Element {
    rsx! {
        fieldset {
            div { role: "list", aria_label: "historyView", }
            button { id: "showButton", disabled: true, tabindex: "2", aria_label: "showButton", "Show" }
            button { id: "restoreButton", disabled: true, tabindex: "3", aria_label: "restoreButton", "Restore" }
            button { id: "deleteButton", disabled: true, tabindex: "4", aria_label: "deleteButton", "Delete" }
            button { id: "deleteAllButton", disabled: true, tabindex: "5", aria_label: "deleteAllButton", "Delete all" }
        }
    }
}

#[component]
pub(super) fn GroupFields(draft: Zeroizing<String>) -> Element {
    rsx! {
        fieldset {
            label { "Name" }
            input { id: "editName", r#type: "text", tabindex: "1", aria_label: "editName", value: "{draft.as_str()}", }
            label { "Notes" }
            input { id: "editNotes", r#type: "text", tabindex: "2", aria_label: "editNotes", }
            label {
                input { id: "expireCheck", r#type: "checkbox", tabindex: "3", }
                "Expires"
            }
            input { id: "expireDatePicker", r#type: "text", disabled: true, tabindex: "4", aria_label: "expireDatePicker", }
            label { "Search" }
            select { id: "searchComboBox", tabindex: "5", aria_label: "searchComboBox", }
            label { "Auto-type" }
            select { id: "autotypeComboBox", tabindex: "6", aria_label: "autotypeComboBox", }
            label {
                input { id: "autoTypeSequenceInherit", r#type: "radio", tabindex: "0", }
                "Use default auto-type sequence of parent group"
            }
            label {
                input { id: "autoTypeSequenceCustomRadio", r#type: "radio", tabindex: "0", }
                "Set default auto-type sequence"
            }
            input { id: "autoTypeSequenceCustomEdit", r#type: "text", disabled: true, tabindex: "0", aria_label: "autoTypeSequenceCustomEdit", }
        }
    }
}

#[component]
pub(super) fn PasswordGenerator() -> Element {
    rsx! {
        fieldset {
            label { "Password:" }
            button { id: "togglePasswordButton", tabindex: "2", aria_label: "togglePasswordButton", }
            label { "Length:" }
            input { id: "sliderLength", r#type: "range", tabindex: "3", aria_label: "sliderLength", value: "16", }
            input { id: "spinBoxLength", r#type: "number", tabindex: "4", aria_label: "spinBoxLength", value: "16", }
            label { "Character Types" }
            button { id: "checkBoxUpper", title: "Upper Case Letters", tabindex: "5", aria_label: "checkBoxUpper", "A-Z" }
            button { id: "checkBoxLower", title: "Lower Case Letters", tabindex: "6", aria_label: "checkBoxLower", "a-z" }
            button { id: "checkBoxNumbers", title: "Numbers", tabindex: "7", aria_label: "checkBoxNumbers", "0-9" }
            button { id: "checkBoxSpecialChars", title: "Special Characters", tabindex: "8", aria_label: "checkBoxSpecialChars", "/*_& ..." }
            label {
                input { id: "checkBoxExcludeAlike", r#type: "checkbox", checked: true, tabindex: "9", }
                "Exclude look-alike characters"
            }
            label {
                input { id: "checkBoxEnsureEvery", r#type: "checkbox", checked: true, tabindex: "10", }
                "Ensure that the password contains characters from every group"
            }
            button { id: "buttonApply", disabled: true, tabindex: "11", aria_label: "buttonApply", "Accept" }
        }
    }
}

#[component]
pub(super) fn SearchBar() -> Element {
    rsx! {
        fieldset {
            button { id: "closeSearchButton", tabindex: "1", aria_label: "closeSearchButton", }
            label { "Find:" }
            label {
                input { id: "caseSensitiveCheckBox", r#type: "checkbox", tabindex: "3", }
                "Case sensitive"
            }
            label {
                input { id: "searchCurrentRadioButton", r#type: "radio", tabindex: "4", }
                "Current group"
            }
            label {
                input { id: "searchRootRadioButton", r#type: "radio", checked: true, tabindex: "5", }
                "Root group"
            }
        }
    }
}

use crate::vault::{Format, Memory};
#[component]
pub(super) fn StorageSettings(format: Format, memory: Memory, creating: bool) -> Element {
    rsx! {
        fieldset {
            legend { "Security" }
            label { r#for:"fileFormat","File format" }
            select { id:"fileFormat", disabled: creating,
                for (value,kind) in [("RQDBX",Format::Rqdbx),("KDBX40",Format::Kdbx40),("KDBX41",Format::Kdbx41),("Legacy",Format::Legacy)] {
                    if !creating || kind == Format::Rqdbx { option { value:"{value}",selected:kind==format,"{kind.label()}" } }
                }
            }
            if format==Format::Rqdbx {
                p { "Maximum hybrid · Argon2id 512 MiB · 3 passes · 4 lanes" }
                p { "Use a name without an extension. Personal creates two files in the same folder: Personal and Personal.rqkey." }
                p { "Back up the required .rqkey separately. Without it, the database cannot be recovered." }
                p { "The original KeePassX cannot open RQDBX 1.0 files." }
            } else if format!=Format::Legacy {
                label { r#for:"argonMemory","Argon2id memory" }
                select { id:"argonMemory",
                    for size in [Memory::MiB64,Memory::MiB128,Memory::MiB256] {
                        option { selected:size==memory,"{size as u32} MiB" }
                    }
                }
            } else {
            label { "Transform rounds:" }
            input { id: "transformRoundsSpinBox", r#type: "number", tabindex: "3", aria_label: "transformRoundsSpinBox", }
            button { id: "transformBenchmarkButton", tabindex: "4", aria_label: "transformBenchmarkButton", "Benchmark" }

            }
        }
    }
}
