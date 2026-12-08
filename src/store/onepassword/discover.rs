use super::STORE_ID;
use super::failure::vendor_said;
use super::item_view::ItemView;
use super::listing::{Matched, match_item};
use super::store::OnePasswordStore;
use crate::error::StoreError;
use crate::store::discover::{Discover, FieldSummary, ItemSummary};
use crate::store::exec::capture;

impl Discover for OnePasswordStore {
    fn id(&self) -> &str {
        STORE_ID
    }

    fn items(&self, vault: Option<&str>) -> Result<Vec<ItemSummary>, StoreError> {
        let vault = self.only_the_pinned_vault(vault)?;
        let items = self.cached_items(vault)?;
        Ok(items
            .iter()
            .map(|record| ItemSummary {
                id: record.id.clone(),
                vault: vault.to_owned(),
                title: record.title.clone(),
                state: record.state_word(),
                kind: match record.category.as_deref() {
                    Some(category) if !category.is_empty() => category.to_ascii_lowercase(),
                    _ => "unknown".to_owned(),
                },
            })
            .collect())
    }

    fn fields(&self, vault: Option<&str>, item: &str) -> Result<Vec<FieldSummary>, StoreError> {
        let vault = self.only_the_pinned_vault(vault)?;
        let items = self.cached_items(vault)?;
        let record = match match_item(&items, item) {
            Matched::One(only) => only,
            Matched::None => {
                return Err(self.backend(format!(
                    "vault `{vault}` holds no item titled `{item}`; `{} items onepassword` \
                     lists the titles it does hold",
                    crate::NAME
                )));
            }
            Matched::OnlyArchived => {
                return Err(self.backend(format!(
                    "the only item titled `{item}` in vault `{vault}` is archived, so no \
                     config entry can resolve against it; restore it first"
                )));
            }
            Matched::Several(several) => {
                return Err(self.backend(format!(
                    "{} live items in vault `{vault}` are titled `{item}`, so this names no \
                     one item — candidates: {}",
                    several.len(),
                    several
                        .iter()
                        .map(|record| record.id.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
        };

        let captured = capture(
            self.view_command(vault, &record.id, &self.vendor_environment()?),
            self.timeout,
        )
        .map_err(|error| self.unreachable(&error))?;

        if !captured.status.success() {
            let said = vendor_said(&captured.stderr);
            return Err(self.backend(format!(
                "cannot inspect `{item}`: {}",
                self.explained(&said)
            )));
        }

        // From here to the end of this function the item's values are in this
        // process. `captured` scrubs its stdout on drop, `view` scrubs the
        // parsed tree on drop, and what outlives both is a list of labels.
        let view = ItemView::parse(&captured.stdout).map_err(|detail| self.backend(detail))?;
        let names = view.field_names();
        if names.is_empty() {
            return Err(self.backend(format!(
                "`{item}` reported no labelled fields; its shape may have changed"
            )));
        }
        Ok(names)
    }
}
