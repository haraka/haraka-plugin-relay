import * as relay from 'haraka-plugin-relay'

const allowed: boolean = relay.is_acl_allowed({ remote: { ip: '192.0.2.1' } })

const hooks: Array<(...args: any[]) => unknown> = [
  relay.register,
  relay.acl,
  relay.pass_relaying,
  relay.dest_domains,
  relay.force_routing,
  relay.all,
]

// @ts-expect-error is_acl_allowed needs a connection
relay.is_acl_allowed()

export { allowed, hooks }
