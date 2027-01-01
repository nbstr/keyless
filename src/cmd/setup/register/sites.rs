//! Finding keyless's handlers in one event's groups, and taking some out.

use super::json::Json;
use super::pointer::{Handler, classify};

/// Where a handler is: its group's index and its own.
pub(crate) type Site = (usize, usize);

/// The handlers of one event's groups, with what each is.
pub(crate) fn survey(groups: &[Json]) -> Vec<(Site, Handler, String)> {
    let mut out = Vec::new();
    for (g, group) in groups.iter().enumerate() {
        let Some(Json::Array(handlers)) = group.get("hooks") else {
            continue;
        };
        for (h, handler) in handlers.iter().enumerate() {
            if let Some(command) = handler.get("command").and_then(Json::as_str) {
                out.push(((g, h), classify(command), command.to_owned()));
            }
        }
    }
    out
}

/// The handler at `site`, mutably.
pub(crate) fn handler_at(groups: &mut [Json], (g, h): Site) -> Option<&mut Json> {
    match groups.get_mut(g)?.get_mut("hooks")? {
        Json::Array(handlers) => handlers.get_mut(h),
        _ => None,
    }
}

/// Remove the handlers at `sites`, and any group they leave with no handler.
pub(crate) fn remove_sites(groups: &mut Vec<Json>, mut sites: Vec<Site>) {
    sites.sort_unstable();
    for &(g, h) in sites.iter().rev() {
        if let Some(Json::Array(handlers)) =
            groups.get_mut(g).and_then(|group| group.get_mut("hooks"))
            && h < handlers.len()
        {
            handlers.remove(h);
        }
    }
    let mut touched: Vec<usize> = sites.iter().map(|(g, _)| *g).collect();
    touched.dedup();
    for &g in touched.iter().rev() {
        let empty = matches!(
            groups.get(g).and_then(|group| group.get("hooks")),
            Some(Json::Array(handlers)) if handlers.is_empty()
        );
        if empty && g < groups.len() {
            groups.remove(g);
        }
    }
}
