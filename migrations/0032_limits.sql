-- The Limits page (v0.31.0): schedules and app groups are created once and shared by any number
-- of phones, instead of one global schedule + per-device overrides and per-device app groups.
-- The phone-facing API doesn't change - handlers::device_api::policy still sends one resolved
-- schedule and a list of groups per phone.

-- Named schedules. Exactly one is the default: a phone with no schedule_id follows it.
CREATE TABLE schedules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    is_default INTEGER NOT NULL DEFAULT 0,
    weekday_start_minutes INTEGER,
    weekday_end_minutes INTEGER,
    weekend_start_minutes INTEGER,
    weekend_end_minutes INTEGER,
    bedtime_start_minutes INTEGER,
    bedtime_end_minutes INTEGER,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Today's global schedule becomes the default.
INSERT INTO schedules (name, is_default, weekday_start_minutes, weekday_end_minutes,
    weekend_start_minutes, weekend_end_minutes, bedtime_start_minutes, bedtime_end_minutes)
SELECT 'Default', 1, weekday_start_minutes, weekday_end_minutes, weekend_start_minutes,
    weekend_end_minutes, bedtime_start_minutes, bedtime_end_minutes
FROM global_schedule WHERE id = 1;
INSERT INTO schedules (name, is_default)
SELECT 'Default', 1 WHERE NOT EXISTS (SELECT 1 FROM schedules);

-- NULL = follow the default schedule. Deleting a schedule sends its phones back to the default.
ALTER TABLE device_policy ADD COLUMN schedule_id INTEGER REFERENCES schedules(id) ON DELETE SET NULL;

-- Every phone that had its own custom schedule gets a schedule named after it. The temporary
-- migrated_from_device column ties each new schedule back to its phone; dropped right after.
ALTER TABLE schedules ADD COLUMN migrated_from_device INTEGER;
INSERT INTO schedules (name, weekday_start_minutes, weekday_end_minutes, weekend_start_minutes,
    weekend_end_minutes, bedtime_start_minutes, bedtime_end_minutes, migrated_from_device)
SELECT d.name, p.weekday_start_minutes, p.weekday_end_minutes, p.weekend_start_minutes,
    p.weekend_end_minutes, p.bedtime_start_minutes, p.bedtime_end_minutes, p.device_id
FROM device_policy p JOIN devices d ON d.id = p.device_id
WHERE p.custom_schedule_enabled = 1;
UPDATE device_policy SET schedule_id =
    (SELECT s.id FROM schedules s WHERE s.migrated_from_device = device_policy.device_id)
WHERE custom_schedule_enabled = 1;
ALTER TABLE schedules DROP COLUMN migrated_from_device;

-- global_schedule and device_policy's custom_schedule_enabled / *_minutes columns are no longer
-- read (kept rather than dropped, so a downgrade still finds them).

-- App groups become shared: the group (name, apps, limit, hours) is one row, and each phone it
-- applies to gets an app_group_devices row holding that phone's own Pause/Allow and its last
-- usage report. Group ids are kept, since phones report usage by group id.
CREATE TABLE app_group_devices_tmp AS
SELECT id AS group_id, device_id, override_mode, override_until_ms, used_minutes, usage_day,
    blocked_reason, usage_reported_at
FROM app_groups;

CREATE TABLE app_groups_new (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    -- JSON array of Android package names.
    packages_json TEXT NOT NULL DEFAULT '[]',
    -- Daily budget across the group's apps, counted separately on each phone. NULL = no limit.
    daily_limit_minutes INTEGER,
    -- Allowed hours, minutes since midnight; NULL (or start == end) = any time.
    allowed_start_minutes INTEGER,
    allowed_end_minutes INTEGER,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
INSERT INTO app_groups_new (id, name, packages_json, daily_limit_minutes, allowed_start_minutes,
    allowed_end_minutes, created_at)
SELECT id, name, packages_json, daily_limit_minutes, allowed_start_minutes, allowed_end_minutes,
    created_at
FROM app_groups;
DROP TABLE app_groups;
ALTER TABLE app_groups_new RENAME TO app_groups;

CREATE TABLE app_group_devices (
    group_id INTEGER NOT NULL REFERENCES app_groups(id) ON DELETE CASCADE,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    -- This phone's "Pause" ('pause') / "Allow" ('allow') until override_until_ms (epoch millis,
    -- phone's clock), NULL = follow the group's rules.
    override_mode TEXT,
    override_until_ms INTEGER,
    -- The phone's last report: minutes used on usage_day (its local date) and why it has the
    -- group blocked ('PAUSED', 'OUTSIDE_HOURS', 'TIME_UP', or NULL).
    used_minutes INTEGER,
    usage_day TEXT,
    blocked_reason TEXT,
    usage_reported_at TEXT,
    PRIMARY KEY (group_id, device_id)
);
INSERT INTO app_group_devices SELECT * FROM app_group_devices_tmp;
DROP TABLE app_group_devices_tmp;
CREATE INDEX idx_app_group_devices_device_id ON app_group_devices (device_id);
