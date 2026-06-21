// SPDX-FileCopyrightText: 2026 Epic Games, Inc.
// SPDX-License-Identifier: MIT
use std::sync::Arc;

use lore_error_set::prelude::*;
use serde::Deserialize;
use serde::Serialize;

use crate::branch;
use crate::errors::*;
use crate::event;
use crate::event::EventError;
use crate::interface::LoreError;
use crate::interface::LoreString;
use crate::lore::BranchId;
use crate::lore_debug;
use crate::lore_trace;
use crate::repository::RepositoryContext;
use crate::util::path::RelativePath;

/// Message types that can be sent to a lock holder.
#[repr(C)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum LoreLockMessageType {
    /// Request the lock holder to release the lock.
    UnlockRequest,
    /// General message to the lock holder.
    General,
}

impl Default for LoreLockMessageType {
    fn default() -> Self {
        Self::General
    }
}

#[derive(Clone, Debug)]
pub struct MessageSendOptions {
    pub file_path: String,
    pub branch: String,
    pub to_user_id: String,
    pub message_type: LoreLockMessageType,
    pub note: String,
}

#[error_set]
pub enum MessageSendError {
    Disconnected,
    InvalidArguments,
    SlowDown,
    NotAuthorized,
    NotAuthenticated,
    Maintenance,
    NotFound,
    NoRemote,
    NotSupported,
    InvalidPath,
    LockNotFound,
    Oversized,
}

impl EventError for MessageSendError {
    fn translated(&self) -> LoreError {
        LoreError::Internal
    }

    fn inner(&self) -> String {
        self.to_string()
    }
}

/// Data for an event reporting a lock message was sent.
#[repr(C)]
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoreLockFileMessageSendEventData {
    /// Path whose lock the message was sent about.
    pub path: LoreString,
    /// Branch the lock is on.
    pub branch: BranchId,
    /// User ID of the lock holder who received the message.
    pub to_user_id: LoreString,
    /// Type of message sent.
    pub message_type: LoreString,
    /// Optional note attached to the message.
    pub note: LoreString,
}

/// Data for an event reporting that a lock message could not be sent.
#[repr(C)]
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoreLockFileMessageSendErrorEventData {
    /// Reason the message could not be sent.
    pub reason: LoreString,
}

pub async fn message_send(
    repository: Arc<RepositoryContext>,
    options: MessageSendOptions,
) -> Result<(), MessageSendError> {
    let remote = repository
        .remote()
        .await
        .forward::<MessageSendError>("Unable to send lock message while offline")?;

    let branch = if options.branch.is_empty() {
        None
    } else {
        let resolved = branch::resolve(repository.clone(), options.branch.as_str())
            .await
            .internal("Invalid branch")?;
        Some(resolved.id)
    };

    let relative_path = RelativePath::new_from_user_path(
        repository.require_path()?,
        &options.file_path,
    )
    .forward_with::<MessageSendError, _>(|| format!("Invalid path: {}", options.file_path))?;

    // Query the lock to verify it exists and get the owner
    let response = remote
        .lock(repository.id)
        .await
        .forward_with::<MessageSendError, _>(|| {
            format!("Failed to connect to remote {}", remote.remote_url())
        })?
        .query(
            branch,
            None,
            Some(&relative_path.to_string()),
        )
        .await
        .forward::<MessageSendError>("Failed to query lock status")?;

    if response.is_empty() {
        lore_trace!("No lock found for path: {}", relative_path.as_str());
        event::LoreEvent::LockMessageSendError(LoreLockFileMessageSendErrorEventData {
            reason: LoreString::from("No lock found for the specified path"),
        })
        .send();
        return Ok(());
    }

    let lock = &response[0];
    let path = &lock.resource.description;
    let lock_branch = lock.resource.branch;

    // Verify the message is being sent to the correct lock holder
    if !options.to_user_id.is_empty() && lock.owner != options.to_user_id {
        lore_trace!(
            "Lock holder {} does not match target user {}",
            lock.owner,
            options.to_user_id
        );
        event::LoreEvent::LockMessageSendError(LoreLockFileMessageSendErrorEventData {
            reason: LoreString::from("Lock holder does not match specified user"),
        })
        .send();
        return Ok(());
    }

    lore_debug!(
        "Sending {:?} message about lock '{}' to user {}",
        options.message_type,
        path,
        lock.owner
    );

    let message_type_str = match options.message_type {
        LoreLockMessageType::UnlockRequest => "unlockRequest",
        LoreLockMessageType::General => "general",
    };

    event::LoreEvent::LockMessageSend(LoreLockFileMessageSendEventData {
        path: path.into(),
        branch: lock_branch,
        to_user_id: LoreString::from(&lock.owner),
        message_type: LoreString::from(message_type_str),
        note: LoreString::from(&options.note),
    })
    .send();

    Ok(())
}
