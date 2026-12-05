-- Whether this phone may have USB / Wireless debugging (adb). Off by default: launcher v0.60.0+
-- blocks debugging and Developer options with DISALLOW_DEBUGGING_FEATURES once enrolled, so a
-- kid can't use adb to get around the controls. A parent turns it on from the device page to
-- troubleshoot, then off again. Set up over Wi-Fi (handlers::phone_setup) turns Developer
-- options off as its last step either way.
ALTER TABLE device_policy ADD COLUMN allow_debugging INTEGER NOT NULL DEFAULT 0;
