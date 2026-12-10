import assert from 'node:assert/strict'
import { describe, it, beforeEach } from 'node:test'

import { makeConnection, makePlugin } from '@haraka/test-fixtures'

const t = {}

const _set_up = () => {
  t.plugin = makePlugin('relay', { register: false })
  t.plugin.cfg = {}
  t.connection = makeConnection()
}

describe('relay', () => {
  describe('plugin', () => {
    beforeEach(_set_up)

    it('should have register function', () => {
      assert.ok(t.plugin)
      assert.equal('function', typeof t.plugin.register)
    })

    it('register function should call register_hook()', () => {
      t.plugin.register()
      assert.ok(t.plugin.hooks.connect)
    })
  })

  describe('load_config_files', () => {
    beforeEach(_set_up)

    it('relay.ini', () => {
      t.plugin.load_relay_ini()
      assert.ok(typeof t.plugin.cfg === 'object')
      assert.ok(t.plugin.cfg)
      assert.ok(t.plugin.cfg.relay)
    })

    it('relay_dest_domains.ini', () => {
      t.plugin.load_dest_domains()
      assert.ok(typeof t.plugin.dest === 'object')
    })
  })

  describe('load_acls', () => {
    beforeEach(_set_up)

    it('strips inline comments from entries', () => {
      t.plugin.config.get = (name) => {
        if (name === 'relay_acl_allow')
          return ['8.8.8.8/32 # my machine', '10.0.0.0/8']
        return []
      }
      t.plugin.load_acls()
      assert.deepEqual(t.plugin.acl_allow, ['8.8.8.8/32', '10.0.0.0/8'])
    })

    it('removes entries that become empty after comment stripping', () => {
      t.plugin.config.get = (name) => {
        if (name === 'relay_acl_allow')
          return ['# whole line comment', '127.0.0.1/32']
        return []
      }
      t.plugin.load_acls()
      assert.deepEqual(t.plugin.acl_allow, ['127.0.0.1/32'])
    })

    it('removes entries with invalid IP addresses', () => {
      t.plugin.config.get = (name) => {
        if (name === 'relay_acl_allow') return ['not-an-ip/32', '127.0.0.1/32']
        return []
      }
      t.plugin.load_acls()
      assert.deepEqual(t.plugin.acl_allow, ['127.0.0.1/32'])
    })

    it('appends /32 for bare IPv4 entries missing a mask', () => {
      t.plugin.config.get = (name) => {
        if (name === 'relay_acl_allow') return ['192.168.1.1']
        return []
      }
      t.plugin.load_acls()
      assert.deepEqual(t.plugin.acl_allow, ['192.168.1.1/32'])
    })

    it('security: comment-tainted entry does not open relay for all IPs', () => {
      // Regression for issue #1: "8.8.8.8/32 # comment" must NOT match arbitrary IPs
      t.plugin.config.get = (name) => {
        if (name === 'relay_acl_allow') return ['8.8.8.8/32 # my machine']
        return []
      }
      t.plugin.load_acls()
      t.connection.remote.ip = '13.37.42.42'
      assert.equal(false, t.plugin.is_acl_allowed(t.connection))
    })
  })

  describe('is_acl_allowed', () => {
    beforeEach(_set_up)

    it('bare IP', () => {
      t.plugin.acl_allow = ['127.0.0.6']
      t.connection.remote.ip = '127.0.0.6'
      assert.equal(true, t.plugin.is_acl_allowed(t.connection))
      t.connection.remote.ip = '127.0.0.5'
      assert.equal(false, t.plugin.is_acl_allowed(t.connection))
      t.connection.remote.ip = '127.0.1.5'
      assert.equal(false, t.plugin.is_acl_allowed(t.connection))
    })

    it('netmask', () => {
      t.plugin.acl_allow = ['127.0.0.6/24']
      t.connection.remote.ip = '127.0.0.6'
      assert.equal(true, t.plugin.is_acl_allowed(t.connection))
      t.connection.remote.ip = '127.0.0.5'
      assert.equal(true, t.plugin.is_acl_allowed(t.connection))
      t.connection.remote.ip = '127.0.1.5'
      assert.equal(false, t.plugin.is_acl_allowed(t.connection))
    })

    it('mixed (ipv4 & ipv6 (Issue #428))', () => {
      t.connection.remote.ip = '2607:f060:b008:feed::2'
      assert.equal(false, t.plugin.is_acl_allowed(t.connection))

      t.plugin.acl_allow = ['2607:f060:b008:feed::2/64']
      t.connection.remote.ip = '2607:f060:b008:feed::2'
      assert.equal(true, t.plugin.is_acl_allowed(t.connection))

      t.plugin.acl_allow = ['127.0.0.6/24']
      t.connection.remote.ip = '2607:f060:b008:feed::2'
      assert.equal(false, t.plugin.is_acl_allowed(t.connection))
    })
  })

  describe('acl', () => {
    beforeEach(() => {
      t.plugin = makePlugin('relay', { register: false })
      t.plugin.cfg = { relay: { dest_domains: true } }
      t.connection = makeConnection()
    })

    it('relay.acl=false', async () => {
      t.plugin.cfg.relay.acl = false
      t.plugin.acl(() => {}, t.connection)
      await new Promise((resolve) => {
        t.plugin.pass_relaying((rc) => {
          assert.equal(undefined, rc)
          resolve()
        }, t.connection)
      })
    })

    it('relay.acl=true, miss', async () => {
      t.plugin.cfg.relay.acl = true
      t.plugin.acl(() => {}, t.connection)
      await new Promise((resolve) => {
        t.plugin.pass_relaying((rc) => {
          assert.equal(undefined, rc)
          assert.equal(false, t.connection.relaying)
          resolve()
        }, t.connection)
      })
    })

    it('relay.acl=true, hit', async () => {
      t.plugin.cfg.relay.acl = true
      t.connection.remote.ip = '1.1.1.1'
      t.plugin.acl_allow = ['1.1.1.1/32']
      t.plugin.acl(() => {}, t.connection)
      await new Promise((resolve) => {
        t.plugin.pass_relaying((rc) => {
          assert.equal(OK, rc)
          assert.equal(true, t.connection.relaying)
          resolve()
        }, t.connection)
      })
    })

    it('relay.acl=true, hit, missing mask', async () => {
      t.plugin.cfg.relay.acl = true
      t.connection.remote.ip = '1.1.1.1'
      t.plugin.acl_allow = ['1.1.1.1']
      t.plugin.acl(() => {}, t.connection)
      await new Promise((resolve) => {
        t.plugin.pass_relaying((rc) => {
          assert.equal(OK, rc)
          assert.equal(true, t.connection.relaying)
          resolve()
        }, t.connection)
      })
    })

    it('relay.acl=true, hit, net', async () => {
      t.plugin.cfg.relay.acl = true
      t.connection.remote.ip = '1.1.1.1'
      t.plugin.acl_allow = ['1.1.1.1/24']
      t.plugin.acl(() => {}, t.connection)
      await new Promise((resolve) => {
        t.plugin.pass_relaying((rc) => {
          assert.equal(OK, rc)
          assert.equal(true, t.connection.relaying)
          resolve()
        }, t.connection)
      })
    })
  })

  describe('dest_domains', () => {
    beforeEach(() => {
      t.plugin = makePlugin('relay', { register: false })
      t.plugin.cfg = { relay: { dest_domains: true } }

      t.connection = makeConnection({ withTxn: true })
    })

    it('relay.dest_domains=false', async () => {
      t.plugin.cfg.relay.dest_domains = false
      await new Promise((resolve) => {
        t.plugin.dest_domains(
          (rc) => {
            assert.equal(undefined, rc)
            resolve()
          },
          t.connection,
          [{ host: 'foo' }],
        )
      })
    })

    it('relaying', async () => {
      t.connection.relaying = true
      await new Promise((resolve) => {
        t.plugin.dest_domains(
          (rc) => {
            assert.equal(undefined, rc)
            assert.equal(
              1,
              t.connection.transaction.results.get('relay').skip.length,
            )
            resolve()
          },
          t.connection,
          [{ host: 'foo' }],
        )
      })
    })

    it('no config', async () => {
      await new Promise((resolve) => {
        t.plugin.dest_domains(
          (rc) => {
            assert.equal(undefined, rc)
            assert.equal(
              1,
              t.connection.transaction.results.get('relay').err.length,
            )
            resolve()
          },
          t.connection,
          [{ host: 'foo' }],
        )
      })
    })

    it('action=undef', async () => {
      t.plugin.dest = { domains: { foo: '{"action":"dunno"}' } }
      await new Promise((resolve) => {
        t.plugin.dest_domains(
          (rc) => {
            assert.equal(DENY, rc)
            assert.equal(
              1,
              t.connection.transaction.results.get('relay').fail.length,
            )
            resolve()
          },
          t.connection,
          [{ host: 'foo' }],
        )
      })
    })

    it('action=deny', async () => {
      t.plugin.dest = { domains: { foo: '{"action":"deny"}' } }
      await new Promise((resolve) => {
        t.plugin.dest_domains(
          (rc) => {
            assert.equal(DENY, rc)
            assert.equal(
              1,
              t.connection.transaction.results.get('relay').fail.length,
            )
            resolve()
          },
          t.connection,
          [{ host: 'foo' }],
        )
      })
    })

    it('action=continue', async () => {
      t.plugin.dest = { domains: { foo: '{"action":"continue"}' } }
      await new Promise((resolve) => {
        t.plugin.dest_domains(
          (rc) => {
            assert.equal(CONT, rc)
            assert.equal(
              1,
              t.connection.transaction.results.get('relay').pass.length,
            )
            resolve()
          },
          t.connection,
          [{ host: 'foo' }],
        )
      })
    })

    it('action=accept', async () => {
      t.plugin.dest = { domains: { foo: '{"action":"accept"}' } }
      await new Promise((resolve) => {
        t.plugin.dest_domains(
          (rc) => {
            assert.equal(OK, rc)
            assert.equal(
              1,
              t.connection.transaction.results.get('relay').pass.length,
            )
            resolve()
          },
          t.connection,
          [{ host: 'foo' }],
        )
      })
    })
  })

  describe('dest_domains, multiple recipients', () => {
    const rcpt = (plugin, connection, host) =>
      new Promise((resolve) =>
        plugin.dest_domains(resolve, connection, [{ host }]),
      )

    beforeEach(() => {
      t.plugin = makePlugin('relay', { register: false })
      t.plugin.cfg = { relay: { dest_domains: true } }
      t.plugin.dest = {
        domains: {
          'accept.test': '{"action":"accept"}',
          'continue.test': '{"action":"continue"}',
        },
      }
      t.connection = makeConnection({ withTxn: true })
    })

    for (const local of ['accept.test', 'continue.test']) {
      it(`denies an external recipient after ${local}`, async () => {
        await rcpt(t.plugin, t.connection, local)
        assert.equal(t.connection.relaying, true)
        assert.equal(await rcpt(t.plugin, t.connection, 'example.com'), DENY)
      })
    }

    it('checks each listed recipient', async () => {
      assert.equal(await rcpt(t.plugin, t.connection, 'continue.test'), CONT)
      assert.equal(await rcpt(t.plugin, t.connection, 'accept.test'), OK)
      assert.equal(t.connection.transaction.results.get('relay').pass.length, 2)
    })

    it('ACL/AUTH relaying still skips the check', async () => {
      t.connection.relaying = true
      assert.equal(await rcpt(t.plugin, t.connection, 'example.com'), undefined)
    })
  })

  describe('force_routing', () => {
    beforeEach(() => {
      t.plugin = makePlugin('relay', { register: false })
      t.plugin.cfg = { relay: { force_routing: true } }
      t.plugin.dest = {}

      t.connection = makeConnection({ withTxn: true })
    })

    it('relay.force_routing=false', async () => {
      t.plugin.cfg.relay.force_routing = false
      await new Promise((resolve) => {
        t.plugin.force_routing(
          (rc) => {
            assert.equal(undefined, rc)
            resolve()
          },
          t.connection,
          'foo',
        )
      })
    })

    it('dest_domains empty', async () => {
      await new Promise((resolve) => {
        t.plugin.force_routing(
          (rc) => {
            assert.equal(undefined, rc)
            resolve()
          },
          t.connection,
          'foo',
        )
      })
    })

    it('dest_domains, no route', async () => {
      t.plugin.dest = { domains: { foo: '{"action":"blah blah"}' } }
      await new Promise((resolve) => {
        t.plugin.force_routing(
          (rc, nexthop) => {
            assert.equal(undefined, rc)
            assert.equal(undefined, nexthop)
            resolve()
          },
          t.connection,
          'foo',
        )
      })
    })

    it('dest_domains, route', async () => {
      t.plugin.dest = {
        domains: { foo: '{"action":"blah blah","nexthop":"other-server"}' },
      }
      await new Promise((resolve) => {
        t.plugin.force_routing(
          (rc, nexthop) => {
            assert.equal(OK, rc)
            assert.equal('other-server', nexthop)
            resolve()
          },
          t.connection,
          'foo',
        )
      })
    })

    it('dest-domains, any', async () => {
      t.plugin.dest = {
        domains: {
          foo: '{"action":"blah blah","nexthop":"other-server"}',
          any: '{"action":"blah blah","nexthop":"any-server"}',
        },
      }
      await new Promise((resolve) => {
        t.plugin.force_routing(
          (rc, nexthop) => {
            assert.equal(OK, rc)
            assert.equal('any-server', nexthop)
            resolve()
          },
          t.connection,
          'not',
        )
      })
    })

    it('route hook relays to the nexthop', async () => {
      t.plugin.dest = { domains: { foo: '{"nexthop":"other-server:2525"}' } }
      const answer = await new Promise((resolve) => {
        t.plugin.force_route(
          (rc, changes) => resolve({ rc, changes }),
          {},
          { domain: 'foo' },
        )
      })
      assert.deepEqual(answer, {
        rc: OK,
        changes: { relay: 'other-server:2525' },
      })
    })

    it('route hook leaves a domain without a nexthop to get_mx', async () => {
      t.plugin.dest = { domains: { foo: '{"action":"blah blah"}' } }
      const rc = await new Promise((resolve) => {
        t.plugin.force_route(resolve, {}, { domain: 'foo' })
      })
      assert.equal(rc, undefined)
    })

    it('get_mx leaves the domain to the route hook when core has one', async () => {
      t.plugin.dest = { domains: { foo: '{"nexthop":"other-server"}' } }
      const rc = await new Promise((resolve) => {
        t.plugin.force_routing(resolve, { route: { domain: 'foo' } }, 'foo')
      })
      assert.equal(rc, undefined)
    })
  })

  describe('all', () => {
    beforeEach(_set_up)

    it('register_hook() should register available function', () => {
      assert.ok(t.plugin.all)
      assert.equal('function', typeof t.plugin.all)
      t.plugin.register()
      t.plugin.cfg.relay.all = true
      t.plugin.register_hook('rcpt', 'all') // register() doesn't b/c config is disabled
      assert.equal(t.plugin.hooks.rcpt[0], 'all')
    })

    it('all hook always returns OK', async () => {
      t.plugin.cfg.relay = { all: true }
      await new Promise((resolve) => {
        t.plugin.all(
          (action) => {
            assert.equal(action, OK)
            resolve()
          },
          t.connection,
          ['foo@bar.com'],
        )
      })
    })

    it('all hook always sets connection.relaying to true', async () => {
      t.plugin.cfg.relay = { all: true }
      await new Promise((resolve) => {
        t.plugin.all(
          () => {
            assert.equal(t.connection.relaying, true)
            resolve()
          },
          t.connection,
          ['foo@bar.com'],
        )
      })
    })
  })
})

describe('load_acls prefixes', () => {
  beforeEach(_set_up)

  const load = (entries) => {
    t.plugin.config.get = () => entries
    t.plugin.load_acls()
  }

  it('appends /128 to an IPv6 entry without a prefix', () => {
    load(['2001:db8::1'])
    assert.deepEqual(t.plugin.acl_allow, ['2001:db8::1/128'])
    t.connection.remote.ip = '2001:db8::5'
    assert.equal(t.plugin.is_acl_allowed(t.connection), false)
    t.connection.remote.ip = '2001:db8::1'
    assert.equal(t.plugin.is_acl_allowed(t.connection), true)
  })

  it('drops an entry with an invalid prefix', () => {
    load(['192.0.2.1/40', '192.0.2.2/abc', '2001:db8::/129', '192.0.2.3/24'])
    assert.deepEqual(t.plugin.acl_allow, ['192.0.2.3/24'])
  })

  it('leaves the loaded config list unmodified', () => {
    const entries = ['192.0.2.1 # host', '# comment']
    load(entries)
    assert.deepEqual(entries, ['192.0.2.1 # host', '# comment'])
  })
})

describe('load_acls 1.x entry forms', () => {
  beforeEach(_set_up)

  it('treats an empty prefix as missing', () => {
    t.plugin.config.get = () => ['203.0.113.5/']
    t.plugin.load_acls()
    assert.deepEqual(t.plugin.acl_allow, ['203.0.113.5/32'])
  })

  it('ignores text after the entry', () => {
    t.plugin.config.get = () => ['10.0.0.0/8 office']
    t.plugin.load_acls()
    assert.deepEqual(t.plugin.acl_allow, ['10.0.0.0/8'])
  })
})

describe('is_acl_allowed /0', () => {
  beforeEach(_set_up)

  it('matches every address', () => {
    t.plugin.acl_allow = ['0.0.0.0/0', '::/0']
    for (const ip of ['198.51.100.7', '2001:db8::7']) {
      t.connection.remote.ip = ip
      assert.equal(t.plugin.is_acl_allowed(t.connection), true, ip)
    }
  })
})

describe('dest_domains, own postmaster', () => {
  const run = (rcpt) =>
    new Promise((resolve) =>
      t.plugin.dest_domains((...args) => resolve(args), t.connection, [rcpt]),
    )

  beforeEach(() => {
    t.plugin = makePlugin('relay', { register: false })
    t.plugin.cfg = { relay: { dest_domains: true } }
    t.plugin.dest = { domains: { 'example.com': '{"action":"accept"}' } }
    t.connection = makeConnection({ withTxn: true })
    t.connection.local.host = 'mx.example.net'
  })

  it('skips postmaster@ the local host', async () => {
    assert.deepEqual(
      await run({
        host: 'mx.example.net',
        address: 'postmaster@mx.example.net',
      }),
      [],
    )
  })

  it('skips the configured connection.ini postmaster', async () => {
    t.plugin.config.get = (name) =>
      name === 'connection.ini'
        ? { main: { postmaster: 'Abuse@Example.org' } }
        : {}
    assert.deepEqual(
      await run({ host: 'example.org', address: 'abuse@example.org' }),
      [],
    )
  })

  it('still denies postmaster at another domain', async () => {
    const [rc] = await run({
      host: 'elsewhere.example',
      address: 'postmaster@elsewhere.example',
    })
    assert.equal(rc, DENY)
  })
})

describe('load_dest_domains keys', () => {
  beforeEach(_set_up)

  it('matches regardless of case or IDN form', () => {
    t.plugin.config.get = () => ({
      domains: { 'Example.COM': 'a', 'bücher.example': 'b' },
    })
    t.plugin.load_dest_domains()
    assert.equal(t.plugin.dest.domains['example.com'], 'a')
    assert.equal(t.plugin.dest.domains['xn--bcher-kva.example'], 'b')
  })

  it('leaves domains undefined without a [domains] section', () => {
    t.plugin.config.get = () => ({ main: {} })
    t.plugin.load_dest_domains()
    assert.equal(t.plugin.dest.domains, undefined)
  })
})
