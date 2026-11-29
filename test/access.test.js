// add_user and site_access against a fake Authentik: no change of policy mode may widen access.
const test = require("node:test");
const assert = require("node:assert");

// The configuration is read at load time; nothing here is contacted.
Object.assign(process.env, {
  DOMAINS: "example.test",
  LAN_HOST: "192.0.2.4",
  LAN_RANGES: "192.0.2.0/24",
  ADGUARD_URL: "http://127.0.0.1:1",
  AUTHENTIK_URL: "http://127.0.0.1:1",
  AUTHENTIK_PUBLIC_URL: "http://127.0.0.1:1",
  BASIC_AUTH_USERS: "tester",
});

let state;
const authentik = require.resolve("../lib/authentik");
require.cache[authentik] = {
  id: authentik,
  filename: authentik,
  loaded: true,
  exports: {
    ak: async () => {
      throw new Error("plans must not write");
    },
    all: async (url) => {
      if (url.startsWith("/policies/bindings/")) return state.bindings;
      if (url.startsWith("/core/users/?username=")) return state.users.filter((u) => url.endsWith(`=${u.username}`));
      if (url.startsWith("/core/users/")) return state.users;
      if (url.startsWith("/core/brands/")) return [{ default: true, flow_recovery: "flow" }];
      if (url.startsWith("/core/applications/")) return [state.app, ...state.otherApps];
      throw new Error(`unexpected ${url}`);
    },
    findApplication: async () => state.app,
    providerKind: () => "proxy",
    oidcInfo: async () => ({}),
  },
};

const { addUser } = require("../lib/users");
const access = require("../lib/access");

const user = (pk, extra = {}) => ({ pk: `u${pk}`, target: "app", user: pk, user_obj: { username: `user${pk}` }, enabled: true, ...extra });
const group = (pk) => ({ pk: `g${pk}`, target: "app", group: `group${pk}`, enabled: true });
const policy = (extra = {}) => ({ pk: "pol", target: "app", policy: "expr", enabled: true, ...extra });

const setup = (mode, bindings, otherApps = []) => {
  state = {
    app: { pk: "app", slug: "app", name: "App", policy_engine_mode: mode },
    otherApps,
    bindings,
    users: [
      { pk: 1, username: "user1", email: "one@example.test" },
      { pk: 2, username: "user2", email: "two@example.test" },
    ],
  };
};

const add = () => addUser({ username: "guest", name: "Guest", email: "guest@example.test", application: "app" });
const manage = (users) => access.manage({ application: "app", users });

for (const [name, bindings] of [
  ["a policy", [user(1), policy()]],
  ["a negated binding", [user(1, { negate: true })]],
  ["a group among several bindings", [group(1), user(1)]],
]) {
  test(`add_user refuses to switch an "all" app that has ${name}`, async () => {
    setup("all", bindings);
    await assert.rejects(add(), /by hand/);
  });
}

test('add_user still switches an "all" app bound to users only, or to one group', async () => {
  for (const bindings of [[user(1), user(2)], [group(1)]]) {
    setup("all", bindings);
    assert.strictEqual((await add()).plan.policy_engine_mode.to, "any");
  }
});

test('add_user leaves an "any" app with a policy alone', async () => {
  setup("any", [user(1), policy()]);
  assert.strictEqual((await add()).plan.policy_engine_mode, undefined);
});

test("a disabled restriction doesn't block the switch", async () => {
  setup("all", [user(1), policy({ enabled: false })]);
  assert.strictEqual((await add()).plan.policy_engine_mode.to, "any");
});

test("add_user treats an app whose bindings are all disabled as open", async () => {
  setup("any", [user(1, { enabled: false })]);
  await assert.rejects(add(), /open to every Authentik user/);
});

test("add_user warns about another app that has only disabled bindings", async () => {
  setup("any", [user(1), { pk: "x", target: "other", user: 2, enabled: false }], [{ pk: "other", slug: "other" }]);
  assert.deepStrictEqual((await add()).plan.other_apps_open_to_everyone, ["other"]);
});

test('site_access refuses to switch an "all" app that keeps a policy', async () => {
  setup("all", [user(1), policy()]);
  await assert.rejects(manage(["user1", "user2"]), /by hand/);
});

test("site_access adds an enabled binding where only a disabled one exists", async () => {
  setup("any", [user(1, { enabled: false })]);
  const { plan } = await manage(["user1"]);
  assert.deepStrictEqual(plan.add.map((b) => b.label), ["user user1"]);
  assert.strictEqual(plan.current.open_to_everyone, true);
});
