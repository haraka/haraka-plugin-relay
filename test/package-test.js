import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { describe, it } from 'node:test'

const require = createRequire(import.meta.url)

describe('package entry', () => {
  it('import() exposes the plugin', async () => {
    const plugin = await import('haraka-plugin-relay')
    assert.equal(typeof plugin.register, 'function')
    assert.equal(typeof plugin.is_acl_allowed, 'function')
  })

  it('require() returns the same module, as plugin loaders do', async () => {
    const plugin = require('haraka-plugin-relay')
    const esm = await import('haraka-plugin-relay')
    assert.equal(plugin.is_acl_allowed, esm.is_acl_allowed)
  })

  it('rejects deep imports', async () => {
    await assert.rejects(import('haraka-plugin-relay/config/relay.ini'), {
      code: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    })
  })
})
