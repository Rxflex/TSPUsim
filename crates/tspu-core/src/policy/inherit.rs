//! Profile inheritance: `[profile] extends = "base.toml"` starts from another
//! profile, so operator and region variants share one base.

use super::PolicyError;
use std::path::{Path, PathBuf};
use toml::{Table, Value};

const MAX_DEPTH: usize = 8;

/// Reads a profile, with `read`, and the chain of profiles it extends into
/// one table.
pub(super) fn resolve(
    path: &Path,
    read: &dyn Fn(&Path) -> Result<String, PolicyError>,
) -> Result<Table, PolicyError> {
    resolve_at(path, 0, read)
}

fn resolve_at(
    path: &Path,
    depth: usize,
    read: &dyn Fn(&Path) -> Result<String, PolicyError>,
) -> Result<Table, PolicyError> {
    if depth > MAX_DEPTH {
        return Err(PolicyError::Invalid(format!(
            "{} extends too deep (more than {MAX_DEPTH} levels, or a loop)",
            path.display()
        )));
    }
    let child: Table = toml::from_str(&read(path)?)?;
    let Some(base) = parent(&child, path) else {
        return Ok(child);
    };
    let mut merged = resolve_at(&base, depth + 1, read)?;
    merge(&mut merged, child);
    drop_rules(&mut merged);
    Ok(merged)
}

/// The file named by `[profile] extends`, relative to the child.
fn parent(child: &Table, path: &Path) -> Option<PathBuf> {
    let name = child.get("profile")?.get("extends")?.as_str()?;
    Some(path.parent().unwrap_or(Path::new("")).join(name))
}

/// Child values win; tables merge key by key; rules merge by `id`: a child
/// rule with a base rule's id overrides only the keys it sets. `without` is
/// not inherited.
fn merge(base: &mut Table, child: Table) {
    if let Some(Value::Table(p)) = base.get_mut("profile") {
        p.remove("without");
    }
    for (key, value) in child {
        match (base.get_mut(&key), value) {
            (Some(Value::Array(rules)), Value::Array(more)) if key == "rule" => {
                for rule in more {
                    let id = rule.get("id").cloned();
                    match (rules.iter_mut().find(|r| id.is_some() && r.get("id") == id.as_ref()), rule) {
                        (Some(Value::Table(slot)), Value::Table(rule)) => merge(slot, rule),
                        (_, rule) => rules.push(rule),
                    }
                }
            }
            (Some(Value::Table(mine)), Value::Table(theirs)) => merge(mine, theirs),
            (_, value) => {
                base.insert(key, value);
            }
        }
    }
}

/// Removes the base rules listed in `[profile] without`.
fn drop_rules(table: &mut Table) {
    let without: Vec<Value> = table
        .get("profile")
        .and_then(|p| p.get("without"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if let Some(Value::Array(rules)) = table.get_mut("rule") {
        rules.retain(|r| r.get("id").is_none_or(|id| !without.contains(id)));
    }
}
