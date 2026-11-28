-- Kids MDM IM (messenger) parental controls set from the device's Messenger page. The launcher
-- (v0.59.0+) hands them to the messenger as Android managed configuration. The messenger applies
-- them each time the parent saves the page (im_settings_revision goes up); a change made on the
-- phone afterwards stays until the next save here ("last change wins").
--
-- The three on/off settings are NULL for "set on the phone" (the page leaves the phone's own
-- choice alone), 1 = on, 0 = off.
ALTER TABLE device_policy ADD COLUMN im_block_voice_calls INTEGER;
ALTER TABLE device_policy ADD COLUMN im_block_video_calls INTEGER;
ALTER TABLE device_policy ADD COLUMN im_approved_contacts_only INTEGER;
-- Approved contacts as the parent typed them, one per line: phone number or Signal username,
-- then an optional name. NULL/blank = none from the server (contacts added on the phone stay).
ALTER TABLE device_policy ADD COLUMN im_approved_contacts TEXT;
-- MollySocket address for UnifiedPush. NULL/blank = leave the phone's delivery choice alone.
ALTER TABLE device_policy ADD COLUMN im_mollysocket_url TEXT;
-- 0 = never saved, so nothing is sent to the phone.
ALTER TABLE device_policy ADD COLUMN im_settings_revision INTEGER NOT NULL DEFAULT 0;
