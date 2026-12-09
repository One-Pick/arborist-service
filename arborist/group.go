package arborist

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jmoiron/sqlx"
	"github.com/lib/pq"
)

const AnonymousGroup = "anonymous"
const LoggedInGroup = "logged-in"

type Group struct {
	Name string `json:"name"`
	// Users are the people added to this group itself, not those who are in it only through a subgroup (a
	// user's own `groups` lists those). It stays direct because `PUT /group` replaces it: reading a group and
	// writing it back must not turn inherited members into direct ones.
	Users    []string `json:"users"`
	Policies []string `json:"policies"`
	// Subgroups are the groups directly inside this one: their members are in this group too, so its
	// policies reach them. Sent on create, they are the links to make; sent on overwrite, they replace the
	// group's links (an empty list clears them); left out (or null) on overwrite, the links stay as they are.
	Subgroups []string `json:"subgroups"`
}

func (group *Group) UnmarshalJSON(data []byte) error {
	fields := make(map[string]interface{})
	err := json.Unmarshal(data, &fields)
	if err != nil {
		return err
	}
	optionalFields := map[string]struct{}{
		"users":     {},
		"policies":  {},
		"subgroups": {},
	}
	err = validateJSON("group", group, fields, optionalFields)
	if err != nil {
		return err
	}

	// Trick to use `json.Unmarshal` inside here, making a type alias which we
	// cast the Role to. Since this is just type conversion there's no
	// runtime cost.
	type loader Group
	err = json.Unmarshal(data, (*loader)(group))
	if err != nil {
		return err
	}

	return nil
}

type GroupFromQuery struct {
	Name      string         `db:"name"`
	Users     pq.StringArray `db:"users"`
	Policies  pq.StringArray `db:"policies"`
	Subgroups pq.StringArray `db:"subgroups"`
}

func (groupFromQuery *GroupFromQuery) standardize() Group {
	group := Group{
		Name:      groupFromQuery.Name,
		Users:     groupFromQuery.Users,
		Policies:  groupFromQuery.Policies,
		Subgroups: groupFromQuery.Subgroups,
	}
	if group.Subgroups == nil {
		group.Subgroups = []string{}
	}
	return group
}

func groupWithName(db *sqlx.DB, name string) (*GroupFromQuery, error) {
	stmt := `
		SELECT
			grp.name,
			array_remove(array_agg(DISTINCT LOWER(usr.name)), NULL) AS users,
			array_remove(array_agg(DISTINCT policy.name), NULL) AS policies,
			ARRAY(
				SELECT subgroup.name FROM grp_grp
				JOIN grp AS subgroup ON subgroup.id = grp_grp.subgroup_id
				WHERE grp_grp.supergroup_id = grp.id
				ORDER BY subgroup.name
			) AS subgroups
		FROM grp
		LEFT JOIN grp_policy ON grp_policy.grp_id = grp.id
		LEFT JOIN policy ON policy.id = grp_policy.policy_id
		LEFT JOIN usr_grp ON usr_grp.grp_id = grp.id
		LEFT JOIN usr ON usr.id = usr_grp.usr_id
		WHERE grp.name = $1
		GROUP BY grp.id
		LIMIT 1
	`
	groups := []GroupFromQuery{}
	err := db.Select(&groups, stmt, name)
	if err != nil {
		return nil, err
	}
	if len(groups) == 0 {
		return nil, nil
	}
	group := groups[0]
	return &group, nil
}

func listGroupsFromDb(db *sqlx.DB) ([]GroupFromQuery, error) {
	stmt := `
		SELECT
			grp.name,
			array_remove(array_agg(DISTINCT LOWER(usr.name)), NULL) as users,
			array_remove(array_agg(DISTINCT policy.name), NULL) AS policies,
			ARRAY(
				SELECT subgroup.name FROM grp_grp
				JOIN grp AS subgroup ON subgroup.id = grp_grp.subgroup_id
				WHERE grp_grp.supergroup_id = grp.id
				ORDER BY subgroup.name
			) AS subgroups
		FROM grp
		LEFT JOIN usr_grp ON grp.id = usr_grp.grp_id
		LEFT JOIN usr ON usr.id = usr_grp.usr_id
		LEFT JOIN grp_policy ON grp.id = grp_policy.grp_id
		LEFT JOIN policy ON policy.id = grp_policy.policy_id
		GROUP BY grp.id
	`
	groups := []GroupFromQuery{}
	err := db.Select(&groups, stmt)
	if err != nil {
		return nil, err
	}
	return groups, nil
}

func (group *Group) users(tx *sqlx.Tx) ([]UserFromQuery, error) {
	if len(group.Users) == 0 {
		return []UserFromQuery{}, nil
	}
	users := []UserFromQuery{}
	usersStmt, usersArg := selectInStmt("usr", "name", group.Users)
	err := tx.Select(&users, usersStmt, usersArg)
	if err != nil {
		return nil, err
	}
	return users, nil
}

func (group *Group) policies(tx *sqlx.Tx) ([]PolicyFromQuery, error) {
	if len(group.Policies) == 0 {
		return []PolicyFromQuery{}, nil
	}
	policies := []PolicyFromQuery{}
	policiesStmt, policiesArg := selectInStmt("policy", "name", group.Policies)
	err := tx.Select(&policies, policiesStmt, policiesArg)
	if err != nil {
		return nil, err
	}
	return policies, nil
}

func (group *Group) createInDb(tx *sqlx.Tx, authzProvider sql.NullString) *ErrorResponse {
	var groupID int
	stmt := "INSERT INTO grp(name) VALUES ($1) RETURNING id"
	row := tx.QueryRowx(stmt, group.Name)
	err := row.Scan(&groupID)
	if err != nil {
		// should add more checking here to guarantee the correct error
		// this should only fail because the group was not unique. return error
		// accordingly
		msg := fmt.Sprintf("failed to insert group: group with this name already exists: %s", group.Name)
		return newErrorResponse(msg, 409, &err)
	}

	if errResponse := group.attachUsrAndPolicy(tx, groupID, authzProvider); errResponse != nil {
		return errResponse
	}
	return group.attachSubgroups(tx, groupID)
}

func (group *Group) attachUsrAndPolicy(tx *sqlx.Tx, groupID int, authzProvider sql.NullString) *ErrorResponse {
	// add users to the group
	if len(group.Users) > 0 {
		users, err := group.users(tx)
		if err != nil {
			msg := fmt.Sprintf("database call for users failed: %s", err.Error())
			return newErrorResponse(msg, 500, &err)
		}
		stmt := multiInsertStmt("usr_grp(usr_id, grp_id, authz_provider)", len(group.Users))
		userGroupRows := []interface{}{}
		for _, user := range users {
			userGroupRows = append(userGroupRows, user.ID, groupID, authzProvider)
		}
		if len(group.Users) > len(users) {
			msg := fmt.Sprintf("failed to create group %s while adding users: Some users do not exist", group.Name)
			return newErrorResponse(msg, 400, nil)
		}
		_, err = tx.Exec(stmt, userGroupRows...)
		if err != nil {
			msg := fmt.Sprintf("failed to create group while adding users: %s", err.Error())
			return newErrorResponse(msg, 500, &err)
		}
	}

	// add policies to the group
	if len(group.Policies) > 0 {
		policies, err := group.policies(tx)
		if err != nil {
			msg := fmt.Sprintf("database call for policies failed: %s", err.Error())
			return newErrorResponse(msg, 500, &err)
		}
		stmt := multiInsertStmt("grp_policy(grp_id, policy_id, authz_provider)", len(group.Policies))
		groupPolicyRows := []interface{}{}
		for _, policy := range policies {
			groupPolicyRows = append(groupPolicyRows, groupID, policy.ID, authzProvider)
		}
		if len(group.Policies) > len(policies) {
			msg := fmt.Sprintf("failed to create group %s while adding policies: Some policies do not exist", group.Name)
			return newErrorResponse(msg, 400, nil)
		}
		_, err = tx.Exec(stmt, groupPolicyRows...)
		if err != nil {
			msg := fmt.Sprintf("failed to create group while adding policies: %s", err.Error())
			return newErrorResponse(msg, 500, &err)
		}
	}

	return nil
}

func (group *Group) deleteInDb(tx *sqlx.Tx) *ErrorResponse {
	if group.Name == AnonymousGroup || group.Name == LoggedInGroup {
		return newErrorResponse("can't delete built-in groups", 400, nil)
	}
	stmt := "DELETE FROM grp WHERE name = $1"
	_, err := tx.Exec(stmt, group.Name)
	if err != nil {
		// TODO: verify correct error
		// group does not exist; that's fine
		return nil
	}
	return nil
}

func (group *Group) overwriteInDb(tx *sqlx.Tx, authzProvider sql.NullString) *ErrorResponse {
	var groupID int
	stmt := "SELECT id FROM grp WHERE name = $1 FOR UPDATE"
	row := tx.QueryRowx(stmt, group.Name)
	err := row.Scan(&groupID)
	if err != nil {
		return group.createInDb(tx, authzProvider)
	}

	stmt = "DELETE FROM usr_grp WHERE grp_id = $1"
	if authzProvider.Valid {
		stmt += " AND authz_provider = $2"
		_, err = tx.Exec(stmt, groupID, authzProvider.String)
	} else {
		_, err = tx.Exec(stmt, groupID)
	}
	if err != nil {
		var msg string
		if authzProvider.Valid {
			msg = fmt.Sprintf("failed to clear %s usr_grp for %s", authzProvider.String, group.Name)
		} else {
			msg = fmt.Sprintf("failed to clear usr_grp for %s", group.Name)
		}
		return newErrorResponse(msg, 500, &err)
	}

	stmt = "DELETE FROM grp_policy WHERE grp_id = $1"
	if authzProvider.Valid {
		stmt += " AND authz_provider = $2"
		_, err = tx.Exec(stmt, groupID, authzProvider.String)
	} else {
		_, err = tx.Exec(stmt, groupID)
	}
	if err != nil {
		var msg string
		if authzProvider.Valid {
			msg = fmt.Sprintf("failed to clear %s grp_policy for %s", authzProvider.String, group.Name)
		} else {
			msg = fmt.Sprintf("failed to clear grp_policy for %s", group.Name)
		}
		return newErrorResponse(msg, 500, &err)
	}

	if errResponse := group.attachUsrAndPolicy(tx, groupID, authzProvider); errResponse != nil {
		return errResponse
	}
	// Links to subgroups are replaced only when the request names them.
	if group.Subgroups != nil {
		_, err = tx.Exec("DELETE FROM grp_grp WHERE supergroup_id = $1", groupID)
		if err != nil {
			msg := fmt.Sprintf("failed to clear subgroups for %s", group.Name)
			return newErrorResponse(msg, 500, &err)
		}
	}
	return group.attachSubgroups(tx, groupID)
}

// attachSubgroups makes the groups named in `group.Subgroups` subgroups of this one. A link that would make a
// cycle or a hierarchy that is too deep is refused (400), and so is a group that does not exist.
func (group *Group) attachSubgroups(tx *sqlx.Tx, groupID int) *ErrorResponse {
	if len(group.Subgroups) == 0 {
		return nil
	}
	subgroups := []struct {
		ID   int    `db:"id"`
		Name string `db:"name"`
	}{}
	stmt, arg := selectInStmt("grp", "name", group.Subgroups)
	if err := tx.Select(&subgroups, stmt, arg); err != nil {
		msg := fmt.Sprintf("database call for subgroups failed: %s", err.Error())
		return newErrorResponse(msg, 500, &err)
	}
	found := map[string]int{}
	for _, subgroup := range subgroups {
		found[subgroup.Name] = subgroup.ID
	}
	for _, name := range group.Subgroups {
		subgroupID, ok := found[name]
		if !ok {
			msg := fmt.Sprintf("failed to add subgroups to group %s: group does not exist: %s", group.Name, name)
			return newErrorResponse(msg, 400, nil)
		}
		_, err := tx.Exec(
			"INSERT INTO grp_grp(supergroup_id, subgroup_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
			groupID,
			subgroupID,
		)
		if err != nil {
			return subgroupLinkError(err, group.Name, name)
		}
	}
	return nil
}

// subgroupLinkError is the answer to a link the database refused: the hierarchy rules are the caller's
// mistake (400); anything else is ours.
func subgroupLinkError(err error, supergroup string, subgroup string) *ErrorResponse {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) && pqErr.Code == "23514" {
		msg := fmt.Sprintf("failed to add group %s to group %s: %s", subgroup, supergroup, pqErr.Message)
		return newErrorResponse(msg, 400, nil)
	}
	msg := fmt.Sprintf("failed to add group %s to group %s", subgroup, supergroup)
	return newErrorResponse(msg, 500, &err)
}

// addSubgroup makes `subgroup` part of `supergroup`. Safe to repeat. A deadlock with a concurrent change of
// either group is retried, like every other group write.
func addSubgroup(db *sqlx.DB, supergroup string, subgroup string) *ErrorResponse {
	return transactify(db, func(tx *sqlx.Tx) *ErrorResponse {
		ids := []struct {
			ID   int    `db:"id"`
			Name string `db:"name"`
		}{}
		if err := tx.Select(&ids, "SELECT id, name FROM grp WHERE name IN ($1, $2)", supergroup, subgroup); err != nil {
			return newErrorResponse("group query failed", 500, &err)
		}
		found := map[string]int{}
		for _, row := range ids {
			found[row.Name] = row.ID
		}
		for _, name := range []string{supergroup, subgroup} {
			if _, ok := found[name]; !ok {
				msg := fmt.Sprintf("failed to add subgroup: group does not exist: %s", name)
				return newErrorResponse(msg, 404, nil)
			}
		}
		_, err := tx.Exec(
			"INSERT INTO grp_grp(supergroup_id, subgroup_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
			found[supergroup],
			found[subgroup],
		)
		if err != nil {
			return subgroupLinkError(err, supergroup, subgroup)
		}
		return nil
	})
}

// removeSubgroup takes `subgroup` out of `supergroup`. Safe to repeat.
func removeSubgroup(db *sqlx.DB, supergroup string, subgroup string) *ErrorResponse {
	var existing int
	err := db.Get(&existing, "SELECT count(*) FROM grp WHERE name IN ($1, $2)", supergroup, subgroup)
	if err != nil {
		return newErrorResponse("group query failed", 500, &err)
	}
	want := 2
	if supergroup == subgroup {
		want = 1
	}
	if existing < want {
		return newErrorResponse("failed to remove subgroup: group does not exist", 404, nil)
	}
	_, err = db.Exec(
		`DELETE FROM grp_grp
		 WHERE supergroup_id = (SELECT id FROM grp WHERE name = $1)
		 AND subgroup_id = (SELECT id FROM grp WHERE name = $2)`,
		supergroup,
		subgroup,
	)
	if err != nil {
		return newErrorResponse("remove subgroup query failed", 500, &err)
	}
	return nil
}

func grantGroupPolicy(db *sqlx.DB, groupName string, policyName string, authzProvider sql.NullString) *ErrorResponse {
	stmt := `
		INSERT INTO grp_policy(grp_id, policy_id, authz_provider)
		VALUES ((SELECT id FROM grp WHERE name = $1), (SELECT id FROM policy WHERE name = $2), $3)
	`
	_, err := db.Exec(stmt, groupName, policyName, authzProvider)
	if err != nil {
		group, err := groupWithName(db, groupName)
		if group == nil {
			msg := fmt.Sprintf(
				"failed to grant policy to group: group does not exist: %s",
				groupName,
			)
			return newErrorResponse(msg, 404, nil)
		}
		if err != nil {
			msg := "group query failed"
			return newErrorResponse(msg, 500, &err)
		}
		policy, err := policyWithName(db, policyName)
		if policy == nil {
			msg := fmt.Sprintf(
				"failed to grant policy to group: policy does not exist: %s",
				policyName,
			)
			return newErrorResponse(msg, 400, nil)
		}
		if err != nil {
			msg := "policy query failed"
			return newErrorResponse(msg, 500, &err)
		}
		// at this point, we assume the group already has this policy. this is fine.
	}
	return nil
}

func revokeGroupPolicy(db *sqlx.DB, groupName string, policyName string, authzProvider sql.NullString) *ErrorResponse {
	stmt := `
		DELETE FROM grp_policy
		WHERE grp_id = (SELECT id FROM grp WHERE name = $1)
		AND policy_id = (SELECT id FROM policy WHERE name = $2)
	`
	var err error = nil
	if authzProvider.Valid {
		stmt += " AND authz_provider = $3"
		_, err = db.Exec(stmt, groupName, policyName, authzProvider)
	} else {
		_, err = db.Exec(stmt, groupName, policyName)
	}
	if err != nil {
		msg := "revoke policy query failed"
		return newErrorResponse(msg, 500, &err)
	}
	return nil
}
