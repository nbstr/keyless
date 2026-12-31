//! Taking back exactly what the receipt says setup added to a settings file.

use crate::cmd::receipt::ClaudeRecord;

use super::json::Json;
use super::pointer::Handler;
use super::sites::{Site, remove_sites, survey};

/// Remove exactly what `record` says setup added, and return what changed.
///
/// On each recorded event, the handlers that are a pointer for that event or
/// that name the Python pack (an install from before the pointers recorded
/// the event too). A handler that reaches the pack through somebody's script
/// is theirs and stays. Then the recorded permission rules, and only those.
pub(crate) fn unmerge(doc: &Json, record: &ClaudeRecord) -> (Json, Vec<String>) {
    let mut out = doc.clone();
    let mut changes = Vec::new();
    if let Some(hooks @ Json::Object(_)) = out.get_mut("hooks") {
        for event in &record.events {
            let Some(Json::Array(groups)) = hooks.get_mut(event) else {
                continue;
            };
            let sites: Vec<Site> = survey(groups)
                .into_iter()
                .filter(|(_, handler, _)| match handler {
                    Handler::Ours { pointer, .. } => pointer.event() == event,
                    Handler::Python => true,
                    Handler::OtherKeyless | Handler::Foreign => false,
                })
                .map(|(site, _, _)| site)
                .collect();
            if sites.is_empty() {
                continue;
            }
            remove_sites(groups, sites);
            changes.push(format!("removed the {event} handler"));
            if groups.is_empty() {
                hooks.remove(event);
            }
        }
        if hooks.is_empty_container() {
            out.remove("hooks");
        }
    }
    for (verdict, ours) in [("allow", &record.allow), ("deny", &record.deny)] {
        let Some(permissions) = out.get_mut("permissions") else {
            break;
        };
        let Some(Json::Array(list)) = permissions.get_mut(verdict) else {
            continue;
        };
        let before = list.len();
        list.retain(|rule| {
            !rule
                .as_str()
                .is_some_and(|rule| ours.iter().any(|o| o == rule))
        });
        let removed = before - list.len();
        if removed > 0 {
            changes.push(format!("removed {removed} permission {verdict} rule(s)"));
        }
        if list.is_empty() {
            permissions.remove(verdict);
        }
        if permissions.is_empty_container() {
            out.remove("permissions");
        }
    }
    (out, changes)
}
