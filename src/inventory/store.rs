use super::{Instance, Inventory};
use windows::{
    ApplicationModel::{Package, PackageSignatureKind},
    Management::Deployment::{PackageManager, PackageTypes},
    core::{HSTRING, Result},
};

fn label(value: HSTRING) -> Option<String> {
    let text = value.to_string_lossy();
    let trimmed = text.trim();
    (!trimmed.is_empty()
        && !trimmed.chars().any(char::is_control)
        && !trimmed.starts_with("ms-resource:"))
    .then(|| trimmed.to_owned())
}
fn instance(package: &Package) -> Result<Option<Instance>> {
    if package.SignatureKind()? != PackageSignatureKind::Store
        || package.IsDevelopmentMode()?
        || package.IsStub()?
    {
        return Ok(None);
    }
    let id = package.Id()?;
    let version = id.Version()?;
    let name = package
        .DisplayName()
        .ok()
        .and_then(label)
        .unwrap_or(label(id.Name()?).ok_or_else(windows::core::Error::empty)?);
    Ok(Some(Instance {
        staged_version: None,
        name,
        publisher: package.PublisherDisplayName().ok().and_then(label),
        version: Some(format!(
            "{}.{}.{}.{}",
            version.Major, version.Minor, version.Build, version.Revision
        )),
        id: None,
        scope: "user",
        source: "msix-store",
        identity: label(id.FullName()?).ok_or_else(windows::core::Error::empty)?,
        location: package.InstalledPath().ok().and_then(label),
    }))
}

pub(super) fn append(inventory: &mut Inventory) -> Result<()> {
    let manager = PackageManager::new()?;
    let packages = manager
        .FindPackagesByUserSecurityIdWithPackageTypes(&HSTRING::new(), PackageTypes::Main)?;
    let cursor = packages.First()?;
    while cursor.HasCurrent()? {
        match cursor.Current().and_then(|p| instance(&p)) {
            Ok(Some(item)) => inventory.instances.push(item),
            Ok(None) => {}
            Err(_) => inventory.unreadable += 1,
        }
        cursor.MoveNext()?;
    }
    Ok(())
}

#[test]
fn store_metadata_is_read_only() -> Result<()> {
    let mut inventory = Inventory::default();
    append(&mut inventory)?;
    for package in inventory.instances {
        assert_eq!(package.source, "msix-store");
        assert_eq!(package.scope, "user");
        assert!(package.id.is_none());
        assert!(!package.protected_runtime());
        assert!(!package.name.is_empty());
        assert!(
            package
                .version
                .as_deref()
                .and_then(crate::numeric)
                .is_some()
        );
    }
    assert!(label(HSTRING::from("ms-resource:AppName")).is_none());
    assert!(label(HSTRING::from("one\ntwo")).is_none());
    Ok(())
}
