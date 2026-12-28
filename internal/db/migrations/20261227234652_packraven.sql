-- Add column "packraven_respect_parameters" to table: "server_properties"
ALTER TABLE `server_properties` ADD COLUMN `packraven_respect_parameters` numeric NULL;
-- Add column "packraven_respect_ram" to table: "server_properties"
ALTER TABLE `server_properties` ADD COLUMN `packraven_respect_ram` numeric NULL;
-- Add column "packraven_overwrite_mods" to table: "server_properties"
ALTER TABLE `server_properties` ADD COLUMN `packraven_overwrite_mods` numeric NULL;
-- Add column "packraven_editor_mode" to table: "server_properties"
ALTER TABLE `server_properties` ADD COLUMN `packraven_editor_mode` numeric NULL;
-- Add column "packraven_backup_update" to table: "server_properties"
ALTER TABLE `server_properties` ADD COLUMN `packraven_backup_update` numeric NULL;
