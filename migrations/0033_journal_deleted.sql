-- Messages a parent deleted from the Messages viewer (v0.31.2). Only the phone's own ids are kept
-- (no content), so a re-sent batch - the launcher retries one the server never acknowledged -
-- can't bring a deleted message back. See handlers::journal::delete_* and
-- handlers::device_api::journal_upload.
CREATE TABLE device_journal_deleted (
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    remote_id INTEGER NOT NULL,
    PRIMARY KEY (device_id, remote_id)
);
