pub const LOGO: &[u8] = include_bytes!("../assets/icons/keerust.png");
pub const SMALL: &[u8] = include_bytes!("../assets/icons/keerust-small.png");
pub const LICENSES: &str = concat!(
    include_str!("../assets/licenses/ICONS.txt"),
    "\n",
    include_str!("../assets/licenses/Apache-2.0"),
    "\n",
    include_str!("../assets/licenses/LICENSE.MIT"),
    "\n",
    include_str!("../assets/licenses/LICENSE.CC0")
);

pub fn action(id: &str) -> Option<&'static [u8]> {
    Some(match id {
        "New database" | "DatabaseNew" => {
            include_bytes!("../assets/icons/actions/document-new.svg")
        }
        "Open database" | "DatabaseOpen" => {
            include_bytes!("../assets/icons/actions/document-open.svg")
        }
        "DatabaseClose" => include_bytes!("../assets/icons/actions/document-close.svg"),
        "Save title" | "DatabaseSave" => {
            include_bytes!("../assets/icons/actions/document-save.svg")
        }
        "DatabaseSaveAs" => include_bytes!("../assets/icons/actions/document-save-as.svg"),
        "Quit" => include_bytes!("../assets/icons/actions/application-exit.svg"),
        "ChangeMasterKey" => include_bytes!("../assets/icons/actions/database-change-key.svg"),
        "ChangeDatabaseSettings" => {
            include_bytes!("../assets/icons/actions/document-properties.svg")
        }
        "ImportKeePass1" => include_bytes!("../assets/icons/actions/document-import.svg"),
        "ExportCsv" => include_bytes!("../assets/icons/actions/document-export.svg"),
        "EntryNew" => include_bytes!("../assets/icons/actions/entry-new.svg"),
        "EntryEdit" => include_bytes!("../assets/icons/actions/entry-edit.svg"),
        "EntryDelete" => include_bytes!("../assets/icons/actions/entry-delete.svg"),
        "EntryClone" => include_bytes!("../assets/icons/actions/entry-clone.svg"),
        "GroupNew" => include_bytes!("../assets/icons/actions/group-new.svg"),
        "GroupEdit" => include_bytes!("../assets/icons/actions/group-edit.svg"),
        "GroupDelete" => include_bytes!("../assets/icons/actions/group-delete.svg"),
        "EntryCopyUsername" => include_bytes!("../assets/icons/actions/username-copy.svg"),
        "EntryCopyPassword" => include_bytes!("../assets/icons/actions/password-copy.svg"),
        "EntryCopyURL" => include_bytes!("../assets/icons/actions/url-copy.svg"),
        "EntryOpenUrl" => include_bytes!("../assets/icons/actions/web.svg"),
        "Settings" => include_bytes!("../assets/icons/actions/configure.svg"),
        "GpgMaster" => DATABASE[0],
        "RqkeyHide" => DATABASE[55],
        "IntentAIOps (SSH Connection)" => DATABASE[30],
        "Generator" => include_bytes!("../assets/icons/actions/password-generator.svg"),
        "Auto-Type test" | "EntryAutoType" | "Type keerust" | "keerust → Tab → sample" => {
            include_bytes!("../assets/icons/actions/auto-type.svg")
        }
        "Shortcut test" => include_bytes!("../assets/icons/actions/keyboard-shortcuts.svg"),
        "Lock" | "LockDatabases" => include_bytes!("../assets/icons/actions/database-lock.svg"),
        "Search" => include_bytes!("../assets/icons/actions/system-search.svg"),
        "Cancel" => include_bytes!("../assets/icons/actions/dialog-close.svg"),
        _ => return None,
    })
}

pub const DATABASE: [&[u8]; 69] = [
    include_bytes!("../assets/icons/database/C00_Password.svg"),
    include_bytes!("../assets/icons/database/C01_Package_Network.svg"),
    include_bytes!("../assets/icons/database/C02_MessageBox_Warning.svg"),
    include_bytes!("../assets/icons/database/C03_Server.svg"),
    include_bytes!("../assets/icons/database/C04_Klipper.svg"),
    include_bytes!("../assets/icons/database/C05_Edu_Languages.svg"),
    include_bytes!("../assets/icons/database/C06_KCMDF.svg"),
    include_bytes!("../assets/icons/database/C07_Kate.svg"),
    include_bytes!("../assets/icons/database/C08_Socket.svg"),
    include_bytes!("../assets/icons/database/C09_Identity.svg"),
    include_bytes!("../assets/icons/database/C10_Kontact.svg"),
    include_bytes!("../assets/icons/database/C11_Camera.svg"),
    include_bytes!("../assets/icons/database/C12_IRKickFlash.svg"),
    include_bytes!("../assets/icons/database/C13_KGPG_Key3.svg"),
    include_bytes!("../assets/icons/database/C14_Laptop_Power.svg"),
    include_bytes!("../assets/icons/database/C15_Scanner.svg"),
    include_bytes!("../assets/icons/database/C16_Mozilla_Firebird.svg"),
    include_bytes!("../assets/icons/database/C17_CDROM_Unmount.svg"),
    include_bytes!("../assets/icons/database/C18_Display.svg"),
    include_bytes!("../assets/icons/database/C19_Mail_Generic.svg"),
    include_bytes!("../assets/icons/database/C20_Misc.svg"),
    include_bytes!("../assets/icons/database/C21_KOrganizer.svg"),
    include_bytes!("../assets/icons/database/C22_ASCII.svg"),
    include_bytes!("../assets/icons/database/C23_Icons.svg"),
    include_bytes!("../assets/icons/database/C24_Connect_Established.svg"),
    include_bytes!("../assets/icons/database/C25_Folder_Mail.svg"),
    include_bytes!("../assets/icons/database/C26_FileSave.svg"),
    include_bytes!("../assets/icons/database/C27_NFS_Unmount.svg"),
    include_bytes!("../assets/icons/database/C28_QuickTime.svg"),
    include_bytes!("../assets/icons/database/C29_KGPG_Term.svg"),
    include_bytes!("../assets/icons/database/C30_Konsole.svg"),
    include_bytes!("../assets/icons/database/C31_FilePrint.svg"),
    include_bytes!("../assets/icons/database/C32_FSView.svg"),
    include_bytes!("../assets/icons/database/C33_Run.svg"),
    include_bytes!("../assets/icons/database/C34_Configure.svg"),
    include_bytes!("../assets/icons/database/C35_KRFB.svg"),
    include_bytes!("../assets/icons/database/C36_Ark.svg"),
    include_bytes!("../assets/icons/database/C37_KPercentage.svg"),
    include_bytes!("../assets/icons/database/C38_Samba_Unmount.svg"),
    include_bytes!("../assets/icons/database/C39_History.svg"),
    include_bytes!("../assets/icons/database/C40_Mail_Find.svg"),
    include_bytes!("../assets/icons/database/C41_VectorGfx.svg"),
    include_bytes!("../assets/icons/database/C42_KCMMemory.svg"),
    include_bytes!("../assets/icons/database/C43_EditTrash.svg"),
    include_bytes!("../assets/icons/database/C44_KNotes.svg"),
    include_bytes!("../assets/icons/database/C45_Cancel.svg"),
    include_bytes!("../assets/icons/database/C46_Help.svg"),
    include_bytes!("../assets/icons/database/C47_KPackage.svg"),
    include_bytes!("../assets/icons/database/C48_Folder.svg"),
    include_bytes!("../assets/icons/database/C49_Folder_Blue_Open.svg"),
    include_bytes!("../assets/icons/database/C50_Folder_Tar.svg"),
    include_bytes!("../assets/icons/database/C51_Decrypted.svg"),
    include_bytes!("../assets/icons/database/C52_Encrypted.svg"),
    include_bytes!("../assets/icons/database/C53_Apply.svg"),
    include_bytes!("../assets/icons/database/C54_Signature.svg"),
    include_bytes!("../assets/icons/database/C55_Thumbnail.svg"),
    include_bytes!("../assets/icons/database/C56_KAddressBook.svg"),
    include_bytes!("../assets/icons/database/C57_View_Text.svg"),
    include_bytes!("../assets/icons/database/C58_KGPG.svg"),
    include_bytes!("../assets/icons/database/C59_Package_Development.svg"),
    include_bytes!("../assets/icons/database/C60_KFM_Home.svg"),
    include_bytes!("../assets/icons/database/C61_Services.svg"),
    include_bytes!("../assets/icons/database/C62_Tux.svg"),
    include_bytes!("../assets/icons/database/C63_Feather.svg"),
    SMALL,
    include_bytes!("../assets/icons/database/C65_W.svg"),
    include_bytes!("../assets/icons/database/C66_Money.svg"),
    include_bytes!("../assets/icons/database/C67_Certificate.svg"),
    include_bytes!("../assets/icons/database/C68_BlackBerry.svg"),
];
