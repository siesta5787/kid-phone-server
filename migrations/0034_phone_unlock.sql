-- The parent PIN typed on a phone's lock screen (launcher v0.62.0+) unlocks screen time only and
-- reports it via POST /api/devices/phone-unlock, which records it as an Unlock override from the
-- phone. lock_override_source says who set the current override ('parent' / 'phone', NULL for
-- ones set before this); lock_override_set_ms is when (epoch millis - the parent's press, or the
-- PIN entry on the phone's clock), so a phone reporting late can't undo a Lock the parent pressed
-- after the PIN was typed. See handlers::device_api::phone_unlock.
ALTER TABLE device_policy ADD COLUMN lock_override_source TEXT;
ALTER TABLE device_policy ADD COLUMN lock_override_set_ms INTEGER;
