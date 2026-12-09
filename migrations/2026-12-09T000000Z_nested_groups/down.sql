UPDATE db_version SET (id, version) = (4, '2026-10-30T170000Z_resource_parent_lock');

DROP FUNCTION usr_groups(integer);
DROP TRIGGER grp_grp_check ON grp_grp;
DROP FUNCTION grp_grp_check();
DROP FUNCTION grp_grp_max_depth();
DROP TABLE grp_grp;
