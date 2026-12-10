// relay
//
// documentation via: haraka -h relay

import net from 'node:net'
import { domainToASCII } from 'node:url'

import ipaddr from 'ipaddr.js'

export function register() {
  this.load_relay_ini()

  if (this.cfg.relay.acl) {
    this.load_acls()
    this.register_hook('connect_init', 'acl')
    this.register_hook('connect', 'pass_relaying')
  }

  if (this.cfg.relay.force_routing || this.cfg.relay.dest_domains) {
    this.load_dest_domains()
  }

  if (this.cfg.relay.force_routing) {
    this.register_hook('route', 'force_route')
    this.register_hook('get_mx', 'force_routing')
  }

  if (this.cfg.relay.dest_domains) {
    this.register_hook('rcpt', 'dest_domains')
  }

  if (this.cfg.relay.all) {
    this.register_hook('rcpt', 'all')
  }
}

export function load_relay_ini() {
  this.cfg = this.config.get(
    'relay.ini',
    {
      booleans: [
        '+relay.acl',
        '+relay.force_routing',
        '-relay.all',
        '-relay.dest_domains',
      ],
    },
    () => {
      this.load_relay_ini()
    },
  )
}

export function load_dest_domains() {
  const cfg = this.config.get('relay_dest_domains.ini', 'ini', () => {
    this.load_dest_domains()
  })

  // recipient hosts arrive lower case and in ASCII (punycode) form
  const domains = cfg.domains && Object.create(null)
  for (const [domain, route] of Object.entries(cfg.domains ?? {})) {
    domains[domainToASCII(domain) || domain.toLowerCase()] = route
  }
  this.dest = { ...cfg, domains }
}

export function load_acls() {
  const file_name = 'relay_acl_allow'

  const entries = this.config.get(file_name, 'list', () => {
    this.load_acls()
  })

  /** @type {string[]} */
  this.acl_allow = []
  for (const line of entries) {
    // 1.x accepted text after the entry, as in "10.0.0.0/8 office"
    const [entry] = line.split('#')[0].trim().split(/\s/)
    if (!entry) continue

    const [ip, prefix] = entry.split('/')
    if (!net.isIP(ip)) {
      this.logerror(`invalid entry in ${file_name}: ${ip}`)
      continue
    }

    if (!prefix) {
      const bits = net.isIPv6(ip) ? 128 : 32
      this.loginfo(`appending /${bits} to ${ip} in ${file_name}`)
      this.acl_allow.push(`${ip}/${bits}`)
      continue
    }

    if (!ipaddr.isValidCIDR(entry)) {
      this.logerror(`invalid CIDR prefix in ${file_name}: ${entry}`)
      continue
    }
    this.acl_allow.push(entry)
  }
}

export function acl(next, connection) {
  if (!this.cfg.relay.acl) return next()

  connection.logdebug(
    this,
    `checking ${connection.remote.ip} in relay_acl_allow`,
  )

  if (!this.is_acl_allowed(connection)) {
    connection.results.add(this, { skip: 'acl(unlisted)' })
    return next()
  }

  connection.results.add(this, { pass: 'acl' })
  connection.relaying = true
  return next(OK)
}

export function pass_relaying(next, connection) {
  if (connection.relaying) return next(OK)
  next()
}

/**
 * @param {any} connection
 * @returns {boolean} the remote IP is in relay_acl_allow
 */
export function is_acl_allowed(connection) {
  if (!this.acl_allow?.length) return false

  const { ip } = connection.remote

  for (const item of this.acl_allow) {
    connection.logdebug(this, `checking if ${ip} is in ${item}`)
    const [c_net, prefix] = item.split('/')
    if (!net.isIP(c_net)) continue

    const bits = parseInt(prefix, 10)
    const c_mask = Number.isNaN(bits) ? (net.isIPv6(c_net) ? 128 : 32) : bits
    if (net.isIPv4(ip) && net.isIPv6(c_net)) continue
    if (net.isIPv6(ip) && net.isIPv4(c_net)) continue

    if (ipaddr.parse(ip).match(ipaddr.parse(c_net), c_mask)) {
      connection.logdebug(this, `checking if ${ip} is in ${item}: yes`)
      return true
    }
  }
  return false
}

export function dest_domains(next, connection, params) {
  if (!this.cfg.relay.dest_domains) return next()

  const { relaying, transaction } = connection ?? {}
  if (!transaction) return next()

  // RFC 5321 §4.5.1: MUST accept the Postmaster that core made from RCPT TO:<Postmaster>
  if (this.is_own_postmaster(params[0], connection)) {
    transaction.results.add(this, { skip: 'relay_dest_domain(postmaster)' })
    return next()
  }

  // Relaying granted by ACL or AUTH skips the check. Relaying granted here
  // for an earlier recipient must not, or any later recipient is relayed.
  if (relaying && !transaction.notes.relay_dest_domain) {
    transaction.results.add(this, { skip: 'relay_dest_domain(relay)' })
    return next()
  }

  if (!this.dest) {
    transaction.results.add(this, { err: 'relay_dest_domain(no config!)' })
    return next()
  }

  if (!this.dest.domains) {
    transaction.results.add(this, { skip: 'relay_dest_domain(config)' })
    return next()
  }

  const dest_domain = params[0].host
  connection.logdebug(this, `dest_domain = ${dest_domain}`)

  const dst_cfg = this.dest.domains[dest_domain]
  if (!dst_cfg) {
    transaction.results.add(this, { fail: 'relay_dest_domain' })
    return next(DENY, 'You are not allowed to relay')
  }

  // guard JSON parsing — a malformed entry in relay_dest_domains.ini
  // should fail closed (deny relay) and surface a config error, not throw.
  let parsed
  try {
    parsed = JSON.parse(dst_cfg)
  } catch (err) {
    connection.logerror(
      this,
      `relay_dest_domains[${dest_domain}] is not valid JSON: ${err.message}`,
    )
    transaction.results.add(this, { err: `relay_dest_domain(invalid_json)` })
    return next(DENYSOFT, 'Relay config error')
  }
  const { action } = parsed
  connection.logdebug(this, `found config for ${dest_domain}: ${action}`)

  switch (action) {
    case 'accept':
    case 'continue':
      // relaying routes the message via outbound, where force_routing
      // applies this domain's nexthop
      transaction.notes.relay_dest_domain = true
      connection.relaying = true
      transaction.results.add(this, { pass: 'relay_dest_domain' })
      return next(action === 'accept' ? OK : CONT)
    case 'deny':
      transaction.results.add(this, { fail: 'relay_dest_domain' })
      return next(DENY, 'You are not allowed to relay')
  }

  transaction.results.add(this, { fail: 'relay_dest_domain' })
  next(DENY, 'Mail for that recipient is not accepted here.')
}

/**
 * @param {any} rcpt
 * @param {any} connection
 * @returns {boolean} rcpt is the address core substitutes for RCPT TO:<Postmaster>
 */
export function is_own_postmaster(rcpt, connection) {
  if (!rcpt?.address) return false
  const configured = this.config.get('connection.ini')?.main?.postmaster
  const own = configured || `postmaster@${connection.local?.host}`
  return rcpt.address.toLowerCase() === own.replace(/^<|>$/g, '').toLowerCase()
}

/**
 * @param {string} domain
 * @returns {string | undefined} the force_routing nexthop for domain
 */
export function nexthop_for(domain) {
  if (!this.cfg.relay.force_routing) return
  if (!this.dest?.domains) return
  let route = this.dest.domains[domain]

  if (!route) {
    route = this.dest.domains.any
    if (!route) {
      this.logdebug(`using MX lookup for: ${domain}`)
      return
    }
  }

  // guard JSON parse — fall back to MX lookup
  let nexthop
  try {
    ;({ nexthop } = JSON.parse(route))
  } catch (err) {
    this.logerror(`force_routing: invalid JSON for ${domain}: ${err.message}`)
    return
  }
  if (!nexthop) {
    this.logdebug(`using MX lookup for: ${domain}`)
    return
  }

  this.logdebug(`using ${nexthop} for: ${domain}`)
  return nexthop
}

/**
 * Routes a domain to its nexthop on every delivery attempt, on a Haraka
 * with the route hook.
 * @param {(code?: number, changes?: object) => void} next
 * @param {any} hmail
 * @param {{ domain: string }} route
 */
export function force_route(next, hmail, route) {
  const nexthop = this.nexthop_for(route.domain)
  if (!nexthop) return next()
  next(OK, { relay: nexthop })
}

/**
 * Routes a domain to its nexthop on a Haraka without the route hook.
 * @param {(code?: number, mx?: string) => void} next
 * @param {any} hmail
 * @param {string} domain
 */
export function force_routing(next, hmail, domain) {
  // force_route already answered for this domain
  if (hmail?.route) return next()
  const nexthop = this.nexthop_for(domain)
  if (!nexthop) return next()
  next(OK, nexthop)
}

export function all(next, connection, params) {
  if (!this.cfg.relay.all) return next()

  connection.loginfo(this, `confirming recipient ${params[0]}`)
  connection.relaying = true
  next(OK)
}
