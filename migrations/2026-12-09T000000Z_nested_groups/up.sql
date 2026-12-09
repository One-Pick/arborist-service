UPDATE db_version SET (id, version) = (5, '2026-12-09T000000Z_nested_groups');

-- A group can contain other groups. The people in a subgroup are also in its supergroup, so a policy granted
-- to the supergroup reaches them. Membership of a subgroup that expires (`usr_grp.expires_at`) takes the
-- supergroup access with it: the expiry of the direct membership applies all the way up.
CREATE TABLE grp_grp (
    supergroup_id integer NOT NULL REFERENCES grp(id) ON DELETE CASCADE,
    subgroup_id integer NOT NULL REFERENCES grp(id) ON DELETE CASCADE,
    PRIMARY KEY (supergroup_id, subgroup_id),
    CHECK (supergroup_id <> subgroup_id)
);

CREATE INDEX grp_grp_subgroup_idx ON grp_grp (subgroup_id);

-- The longest chain of groups inside groups (number of links). Authorization follows chains up to this long;
-- the trigger below refuses to make a longer one.
CREATE OR REPLACE FUNCTION grp_grp_max_depth() RETURNS integer LANGUAGE sql IMMUTABLE AS
$$ SELECT 8 $$;

-- Refuses a link that would make a cycle, a chain longer than `grp_grp_max_depth()`, or that involves a
-- built-in group (`anonymous` and `logged-in` have their own meaning: a policy granted to them is everyone's).
CREATE OR REPLACE FUNCTION grp_grp_check() RETURNS TRIGGER LANGUAGE plpgsql AS
$$
DECLARE
    above integer;
    below integer;
BEGIN
    -- One change to the links at a time: two transactions that each look safe could together make a cycle.
    PERFORM pg_advisory_xact_lock(hashtext('arborist.grp_grp'));

    IF EXISTS (SELECT 1 FROM grp WHERE id IN (NEW.supergroup_id, NEW.subgroup_id) AND name IN ('anonymous', 'logged-in')) THEN
        RAISE EXCEPTION 'built-in groups cannot be part of a group hierarchy'
            USING ERRCODE = 'check_violation';
    END IF;

    -- A cycle: the supergroup is already inside the subgroup, directly or deeper.
    IF EXISTS (
        WITH RECURSIVE up(g, d) AS (
            SELECT NEW.supergroup_id, 0
            UNION
            SELECT gg.supergroup_id, up.d + 1 FROM up JOIN grp_grp gg ON gg.subgroup_id = up.g WHERE up.d < 64
        )
        SELECT 1 FROM up WHERE g = NEW.subgroup_id
    ) THEN
        RAISE EXCEPTION 'group hierarchy would contain a cycle'
            USING ERRCODE = 'check_violation';
    END IF;

    -- The chain through the new link: what is above the supergroup, the link, and what is below the subgroup.
    WITH RECURSIVE up(g, d) AS (
        SELECT NEW.supergroup_id, 0
        UNION
        SELECT gg.supergroup_id, up.d + 1 FROM up JOIN grp_grp gg ON gg.subgroup_id = up.g WHERE up.d < 64
    )
    SELECT max(d) INTO above FROM up;
    WITH RECURSIVE down(g, d) AS (
        SELECT NEW.subgroup_id, 0
        UNION
        SELECT gg.subgroup_id, down.d + 1 FROM down JOIN grp_grp gg ON gg.supergroup_id = down.g WHERE down.d < 64
    )
    SELECT max(d) INTO below FROM down;
    IF above + 1 + below > grp_grp_max_depth() THEN
        RAISE EXCEPTION 'group hierarchy would be deeper than % levels', grp_grp_max_depth()
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER grp_grp_check
    BEFORE INSERT OR UPDATE ON grp_grp
    FOR EACH ROW EXECUTE PROCEDURE grp_grp_check();

-- The groups a user is in: the ones they were put in, and every group above them. Each row keeps the expiry
-- of the membership it comes from, so access through a group that expired is gone (a person with another,
-- unexpired way into the same group still has it: any row that has not expired counts).
-- Queries use this where they used `usr_grp`: `JOIN usr_groups(usr.id) AS usr_grp ON TRUE`.
-- It keeps the search path of the migration, so a caller with another one (a SECURITY DEFINER function of a
-- consumer, for example) still finds Arborist's tables.
CREATE OR REPLACE FUNCTION usr_groups(p_usr integer)
    RETURNS TABLE (usr_id integer, grp_id integer, expires_at timestamp with time zone, authz_provider varchar)
    LANGUAGE sql STABLE SET search_path FROM CURRENT AS
$$
    WITH RECURSIVE reach(grp_id, expires_at, authz_provider, depth) AS (
        SELECT ug.grp_id, ug.expires_at, ug.authz_provider, 0
        FROM usr_grp ug WHERE ug.usr_id = p_usr
        UNION
        SELECT gg.supergroup_id, r.expires_at, r.authz_provider, r.depth + 1
        FROM reach r JOIN grp_grp gg ON gg.subgroup_id = r.grp_id
        WHERE r.depth < grp_grp_max_depth()
    )
    SELECT p_usr, r.grp_id, r.expires_at, r.authz_provider FROM reach r
$$;
