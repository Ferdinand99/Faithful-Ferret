//! Test access to the sharing code (delivery 2). Behind `test-support`;
//! never part of a release.

use crate::envelope::open_item_with_key;
use crate::error::Error;
use crate::ids::{ItemId, VaultId};
use crate::item::DecodedItem;
use crate::sharing::OpenedShare;

/// The 32 bytes of the item key an opened share holds, so a test can look
/// for them (and for nothing else) in what crosses accounts.
pub fn item_key_bytes(share: &OpenedShare) -> [u8; 32] {
    *share.item_key().expose()
}

/// Opens the body of any item envelope with the item key of `share`,
/// without the row signature: what a recipient could do with the key alone.
/// A test uses it to show that the key opens its own item and no other.
pub fn open_with_share_key(
    share: &OpenedShare,
    vault_id: &VaultId,
    item_id: ItemId,
    rev: u64,
    envelope: &[u8],
) -> Result<DecodedItem, Error> {
    open_item_with_key(share.item_key(), vault_id, item_id, rev, envelope)
}
