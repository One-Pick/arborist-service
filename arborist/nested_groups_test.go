package arborist_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/uc-cdis/arborist/arborist"
)

// nestedEnv is a server on the test database with the data the nested group tests share: one resource,
// one policy on it (with a role that allows `ng`/`read`), two users and no groups.
type nestedEnv struct {
	t       *testing.T
	db      *sqlx.DB
	handler http.Handler
}

func newNestedEnv(t *testing.T) *nestedEnv {
	db := openTestDB(t)
	server, err := arborist.NewServer().
		WithLogger(log.New(io.Discard, "", 0)).
		WithJWTApp(&mockJWTApp{}).
		WithDB(db).
		Init()
	require.NoError(t, err)
	env := &nestedEnv{t: t, db: db, handler: server.MakeRouter(io.Discard)}
	env.clean()
	t.Cleanup(func() {
		env.clean()
		_ = db.Close()
	})
	env.send("POST", "/resource", `{"path": "/ng"}`, http.StatusCreated)
	env.send("POST", "/role", `{"id": "ng_role", "permissions": [{"id": "ng_perm", "action": {"service": "ng", "method": "read"}}]}`, http.StatusCreated)
	env.send("POST", "/policy", `{"id": "ng_policy", "resource_paths": ["/ng"], "role_ids": ["ng_role"]}`, http.StatusCreated)
	env.send("POST", "/user", `{"name": "ng_alice"}`, http.StatusCreated)
	env.send("POST", "/user", `{"name": "ng_bob"}`, http.StatusCreated)
	return env
}

func (e *nestedEnv) clean() {
	for _, stmt := range []string{
		"DELETE FROM usr_grp",
		"DELETE FROM grp_grp",
		"DELETE FROM grp_policy",
		"DELETE FROM usr_policy",
		"DELETE FROM policy_role",
		"DELETE FROM policy_resource",
		"DELETE FROM policy WHERE name LIKE 'ng\\_%'",
		"DELETE FROM permission WHERE role_id IN (SELECT id FROM role WHERE name LIKE 'ng\\_%')",
		"DELETE FROM role WHERE name LIKE 'ng\\_%'",
		"DELETE FROM resource WHERE path <@ 'ng'",
		"DELETE FROM usr WHERE name LIKE 'ng\\_%'",
		"DELETE FROM grp WHERE name LIKE 'ng\\_%'",
	} {
		_, _ = e.db.Exec(stmt)
	}
}

// send makes a request and checks the status; it returns the body.
func (e *nestedEnv) send(method, path, body string, want int) []byte {
	var reader io.Reader
	if body != "" {
		reader = bytes.NewBufferString(body)
	}
	req, err := http.NewRequest(method, path, reader)
	require.NoError(e.t, err)
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, req)
	require.Equal(e.t, want, w.Code, "%s %s: %s", method, path, w.Body.String())
	return w.Body.Bytes()
}

func (e *nestedEnv) group(name string, extra string) {
	body := fmt.Sprintf(`{"name": %q%s}`, name, extra)
	e.send("POST", "/group", body, http.StatusCreated)
}

func (e *nestedEnv) link(super, sub string, want int) []byte {
	return e.send("PUT", fmt.Sprintf("/group/%s/subgroup/%s", super, sub), "", want)
}

func (e *nestedEnv) unlink(super, sub string, want int) {
	e.send("DELETE", fmt.Sprintf("/group/%s/subgroup/%s", super, sub), "", want)
}

func (e *nestedEnv) join(user, group, expires string) {
	body := fmt.Sprintf(`{"username": %q}`, user)
	if expires != "" {
		body = fmt.Sprintf(`{"username": %q, "expires_at": %q}`, user, expires)
	}
	e.send("POST", fmt.Sprintf("/group/%s/user", group), body, http.StatusNoContent)
}

func (e *nestedEnv) token(user string) string {
	token := TestJWT{username: user, audiences: DefaultExpectedTokenAudiences}
	return token.Encode()
}

// allowed asks `auth/request` whether the user may `ng`/`read` the resource.
func (e *nestedEnv) allowed(user string) bool {
	body := fmt.Sprintf(
		`{"user": {"token": %q}, "request": {"resource": "/ng", "action": {"service": "ng", "method": "read"}}}`,
		e.token(user),
	)
	out := struct {
		Auth bool `json:"auth"`
	}{}
	require.NoError(e.t, json.Unmarshal(e.send("POST", "/auth/request", body, http.StatusOK), &out))
	return out.Auth
}

// resources is what `auth/resources` lists for the user.
func (e *nestedEnv) resources(user string) []string {
	body := fmt.Sprintf(`{"user": {"token": %q}}`, e.token(user))
	out := struct {
		Resources []string `json:"resources"`
	}{}
	require.NoError(e.t, json.Unmarshal(e.send("POST", "/auth/resources", body, http.StatusOK), &out))
	return out.Resources
}

// mapping is what `auth/mapping` says for the user's token.
func (e *nestedEnv) mapping(user string) map[string][]arborist.Action {
	req, err := http.NewRequest("GET", "/auth/mapping", nil)
	require.NoError(e.t, err)
	req.Header.Add("Authorization", "Bearer "+e.token(user))
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, req)
	require.Equal(e.t, http.StatusOK, w.Code, w.Body.String())
	out := map[string][]arborist.Action{}
	require.NoError(e.t, json.Unmarshal(w.Body.Bytes(), &out))
	return out
}

func (e *nestedEnv) readGroup(name string) arborist.Group {
	var group arborist.Group
	require.NoError(e.t, json.Unmarshal(e.send("GET", "/group/"+url.PathEscape(name), "", http.StatusOK), &group))
	return group
}

func TestNestedGroups(t *testing.T) {
	t.Run("PolicyReachesTheMembersOfSubgroups", func(t *testing.T) {
		env := newNestedEnv(t)
		env.group("ng_top", `, "policies": ["ng_policy"]`)
		env.group("ng_mid", "")
		env.group("ng_leaf", "")
		env.join("ng_alice", "ng_leaf", "")

		assert.False(t, env.allowed("ng_alice"), "not linked yet")
		env.link("ng_mid", "ng_leaf", http.StatusNoContent)
		assert.False(t, env.allowed("ng_alice"), "the top group is still out of reach")
		env.link("ng_top", "ng_mid", http.StatusNoContent)
		env.link("ng_top", "ng_mid", http.StatusNoContent) // safe to repeat

		assert.True(t, env.allowed("ng_alice"), "two levels down")
		assert.False(t, env.allowed("ng_bob"), "somebody in no group")
		assert.Contains(t, env.resources("ng_alice"), "/ng")
		assert.NotContains(t, env.resources("ng_bob"), "/ng")
		assert.Equal(t, []arborist.Action{{Service: "ng", Method: "read"}}, env.mapping("ng_alice")["/ng"])
		assert.Empty(t, env.mapping("ng_bob")["/ng"])

		// The user's policies show where the access comes from.
		var alice arborist.User
		require.NoError(t, json.Unmarshal(env.send("GET", "/user/ng_alice", "", http.StatusOK), &alice))
		policies := []string{}
		for _, binding := range alice.Policies {
			policies = append(policies, binding.Policy)
		}
		assert.Contains(t, policies, "ng_policy")
		// So do the groups: the ones above hers are hers too.
		assert.Subset(t, alice.Groups, []string{"ng_leaf", "ng_mid", "ng_top"})
		var listed struct {
			Users []arborist.User `json:"users"`
		}
		require.NoError(t, json.Unmarshal(env.send("GET", "/user", "", http.StatusOK), &listed))
		for _, user := range listed.Users {
			if user.Name == "ng_alice" {
				assert.ElementsMatch(t, []string{"ng_leaf", "ng_mid", "ng_top"}, user.Groups)
			}
		}

		// A policy on the middle group reaches the leaf and not the top; access never flows down.
		env.send("POST", "/user", `{"name": "ng_carol"}`, http.StatusCreated)
		env.join("ng_carol", "ng_top", "")
		env.send("POST", "/group/ng_mid/policy", `{"policy": "ng_policy"}`, http.StatusNoContent)
		env.send("DELETE", "/group/ng_top/policy/ng_policy", "", http.StatusNoContent)
		assert.True(t, env.allowed("ng_alice"), "the leaf is under the middle group")
		assert.False(t, env.allowed("ng_carol"), "the top group's members are not under the middle one")
	})

	t.Run("TakingASubgroupOutTakesTheAccessAway", func(t *testing.T) {
		env := newNestedEnv(t)
		env.group("ng_top", `, "policies": ["ng_policy"]`)
		env.group("ng_leaf", `, "users": ["ng_alice"]`)
		env.link("ng_top", "ng_leaf", http.StatusNoContent)
		assert.True(t, env.allowed("ng_alice"))
		env.unlink("ng_top", "ng_leaf", http.StatusNoContent)
		assert.False(t, env.allowed("ng_alice"))
		env.unlink("ng_top", "ng_leaf", http.StatusNoContent) // safe to repeat
		env.unlink("ng_top", "ng_missing", http.StatusNotFound)

		// Deleting a group takes its links with it.
		env.link("ng_top", "ng_leaf", http.StatusNoContent)
		assert.True(t, env.allowed("ng_alice"))
		env.send("DELETE", "/group/ng_leaf", "", http.StatusNoContent)
		assert.False(t, env.allowed("ng_alice"))
		var links int
		require.NoError(t, env.db.Get(&links, "SELECT count(*) FROM grp_grp"))
		assert.Zero(t, links)
	})

	t.Run("AMembershipThatExpiresTakesTheAccessThroughNestingWithIt", func(t *testing.T) {
		env := newNestedEnv(t)
		env.group("ng_top", `, "policies": ["ng_policy"]`)
		env.group("ng_leaf", "")
		env.link("ng_top", "ng_leaf", http.StatusNoContent)

		env.join("ng_alice", "ng_leaf", time.Now().Add(-time.Hour).UTC().Format(time.RFC3339))
		assert.False(t, env.allowed("ng_alice"), "membership of the leaf has run out")
		assert.NotContains(t, env.resources("ng_alice"), "/ng")

		env.join("ng_alice", "ng_leaf", time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
		assert.True(t, env.allowed("ng_alice"))

		// Another way in that has not run out is enough.
		env.join("ng_alice", "ng_leaf", time.Now().Add(-time.Hour).UTC().Format(time.RFC3339))
		assert.False(t, env.allowed("ng_alice"))
		env.group("ng_other", "")
		env.link("ng_top", "ng_other", http.StatusNoContent)
		env.join("ng_alice", "ng_other", "")
		assert.True(t, env.allowed("ng_alice"))
	})

	t.Run("CyclesDeepHierarchiesAndBuiltInGroupsAreRefused", func(t *testing.T) {
		env := newNestedEnv(t)
		for _, name := range []string{"ng_a", "ng_b", "ng_c"} {
			env.group(name, "")
		}
		env.link("ng_a", "ng_b", http.StatusNoContent)
		env.link("ng_b", "ng_c", http.StatusNoContent)
		body := string(env.link("ng_c", "ng_a", http.StatusBadRequest))
		assert.Contains(t, body, "cycle")
		assert.Contains(t, string(env.link("ng_a", "ng_a", http.StatusBadRequest)), "cycle")
		env.link("ng_a", "ng_c", http.StatusNoContent) // a second way down is not a cycle
		assert.Contains(t, string(env.link("ng_b", "ng_a", http.StatusBadRequest)), "cycle")

		env.link("ng_a", "ng_missing", http.StatusNotFound)
		env.link("ng_missing", "ng_a", http.StatusNotFound)
		assert.Contains(t, string(env.link("ng_a", arborist.AnonymousGroup, http.StatusBadRequest)), "built-in")
		assert.Contains(t, string(env.link(arborist.LoggedInGroup, "ng_a", http.StatusBadRequest)), "built-in")

		// A chain of eight links is the longest; the ninth is refused, at either end.
		for i := 0; i <= 9; i++ {
			env.group(fmt.Sprintf("ng_d%d", i), "")
		}
		for i := 0; i < 8; i++ {
			env.link(fmt.Sprintf("ng_d%d", i), fmt.Sprintf("ng_d%d", i+1), http.StatusNoContent)
		}
		assert.Contains(t, string(env.link("ng_d8", "ng_d9", http.StatusBadRequest)), "deeper")
		assert.Contains(t, string(env.link("ng_d9", "ng_d0", http.StatusBadRequest)), "deeper")
		// Joining two shorter chains into a long one is refused too, and a join that stays within the limit is not.
		for i := 0; i <= 4; i++ {
			env.group(fmt.Sprintf("ng_e%d", i), "")
			env.group(fmt.Sprintf("ng_f%d", i), "")
		}
		for i := 0; i < 4; i++ {
			env.link(fmt.Sprintf("ng_e%d", i), fmt.Sprintf("ng_e%d", i+1), http.StatusNoContent)
			env.link(fmt.Sprintf("ng_f%d", i), fmt.Sprintf("ng_f%d", i+1), http.StatusNoContent)
		}
		assert.Contains(t, string(env.link("ng_e4", "ng_f0", http.StatusBadRequest)), "deeper")
		env.link("ng_e3", "ng_f0", http.StatusNoContent)
	})

	t.Run("GroupsShowTheirSubgroupsAndTakeThemOnCreateAndOverwrite", func(t *testing.T) {
		env := newNestedEnv(t)
		env.group("ng_x", "")
		env.group("ng_y", "")
		env.group("ng_top", `, "subgroups": ["ng_x", "ng_y"]`)
		assert.Equal(t, []string{"ng_x", "ng_y"}, env.readGroup("ng_top").Subgroups)
		env.join("ng_alice", "ng_x", "")
		assert.Empty(t, env.readGroup("ng_top").Users, "users are the group's own, not those of its subgroups")
		assert.Equal(t, []string{"ng_alice"}, env.readGroup("ng_x").Users)
		assert.Empty(t, env.readGroup("ng_x").Subgroups)

		var listed struct {
			Groups []arborist.Group `json:"groups"`
		}
		require.NoError(t, json.Unmarshal(env.send("GET", "/group", "", http.StatusOK), &listed))
		found := false
		for _, group := range listed.Groups {
			if group.Name == "ng_top" {
				found = true
				assert.ElementsMatch(t, []string{"ng_x", "ng_y"}, group.Subgroups)
			}
		}
		assert.True(t, found)

		// An overwrite that does not mention subgroups leaves them; one that does replaces them.
		env.send("PUT", "/group", `{"name": "ng_top", "policies": ["ng_policy"]}`, http.StatusCreated)
		assert.ElementsMatch(t, []string{"ng_x", "ng_y"}, env.readGroup("ng_top").Subgroups)
		env.send("PUT", "/group", `{"name": "ng_top", "subgroups": ["ng_y"]}`, http.StatusCreated)
		assert.Equal(t, []string{"ng_y"}, env.readGroup("ng_top").Subgroups)
		env.send("PUT", "/group", `{"name": "ng_top", "subgroups": []}`, http.StatusCreated)
		assert.Empty(t, env.readGroup("ng_top").Subgroups)

		// What a Go caller sends: an empty list clears the links, no list (nil) leaves them.
		env.send("PUT", "/group", `{"name": "ng_top", "subgroups": ["ng_x", "ng_y"]}`, http.StatusCreated)
		keep, err := json.Marshal(arborist.Group{Name: "ng_top"})
		require.NoError(t, err)
		env.send("PUT", "/group", string(keep), http.StatusCreated)
		assert.ElementsMatch(t, []string{"ng_x", "ng_y"}, env.readGroup("ng_top").Subgroups)
		clear, err := json.Marshal(arborist.Group{Name: "ng_top", Subgroups: []string{}})
		require.NoError(t, err)
		env.send("PUT", "/group", string(clear), http.StatusCreated)
		assert.Equal(t, []string{}, env.readGroup("ng_top").Subgroups, "a group without subgroups says so")

		// A create that names a group that is not there, or a cycle, makes nothing.
		for _, body := range []string{
			`{"name": "ng_new", "subgroups": ["ng_nope"]}`,
			`{"name": "ng_new", "subgroups": ["ng_new"]}`,
		} {
			env.send("POST", "/group", body, http.StatusBadRequest)
			env.send("GET", "/group/ng_new", "", http.StatusNotFound)
		}
		env.send("PUT", "/group", `{"name": "ng_x", "subgroups": ["ng_top"]}`, http.StatusCreated)
		env.send("PUT", "/group", `{"name": "ng_top", "subgroups": ["ng_x"]}`, http.StatusBadRequest)
		assert.Empty(t, env.readGroup("ng_top").Subgroups, "the refused overwrite changed nothing")
		assert.True(t, strings.Contains(strings.Join(env.readGroup("ng_x").Subgroups, ","), "ng_top"))
	})

	t.Run("ConcurrentLinksAndOverwritesOfOneParentAreRetriedNotFailed", func(t *testing.T) {
		env := newNestedEnv(t)
		env.group("ng_top", "")
		const n = 8
		for i := 0; i < n; i++ {
			env.group(fmt.Sprintf("ng_s%d", i), "")
		}
		codes := make(chan int, 2*n)
		var wg sync.WaitGroup
		do := func(method, path, body string) {
			defer wg.Done()
			req, err := http.NewRequest(method, path, bytes.NewBufferString(body))
			if err != nil {
				codes <- -1
				return
			}
			w := httptest.NewRecorder()
			env.handler.ServeHTTP(w, req)
			codes <- w.Code
		}
		for i := 0; i < n; i++ {
			wg.Add(2)
			go do("PUT", fmt.Sprintf("/group/ng_top/subgroup/ng_s%d", i), "")
			go do("PUT", "/group", `{"name": "ng_top", "policies": ["ng_policy"]}`)
		}
		wg.Wait()
		close(codes)
		for code := range codes {
			assert.Less(t, code, 300, "no request fails on a deadlock")
		}
		assert.Len(t, env.readGroup("ng_top").Subgroups, n)
	})
}
