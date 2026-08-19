/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import dns from 'node:dns'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isPrivateIp (ip: string): boolean {
  // Check IPv4
  if (/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(ip)) {
    const parts = ip.split('.').map(Number)
    if (parts.some(isNaN) || parts.some(p => p < 0 || p > 255)) {
      return true // invalid IPv4, treat as unsafe
    }
    // 127.0.0.0/8
    if (parts[0] === 127) return true
    // 10.0.0.0/8
    if (parts[0] === 10) return true
    // 172.16.0.0/12
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true
    // 192.168.0.0/16
    if (parts[0] === 192 && parts[1] === 168) return true
    // 169.254.0.0/16
    if (parts[0] === 169 && parts[1] === 254) return true
    // 0.0.0.0/8
    if (parts[0] === 0) return true
    return false
  }

  // Check IPv6
  const ipv6Lower = ip.toLowerCase().trim()
  if (ipv6Lower === '::1' || ipv6Lower === '0:0:0:0:0:0:0:1') return true
  if (ipv6Lower.startsWith('fe80:')) return true
  if (ipv6Lower.startsWith('fc00:') || ipv6Lower.startsWith('fd00:')) return true
  if (ipv6Lower.startsWith('::ffff:')) {
    const ipv4Part = ipv6Lower.substring(7)
    return isPrivateIp(ipv4Part)
  }

  return false
}

async function isSafeUrl (urlString: string): Promise<boolean> {
  try {
    const parsed = new URL(urlString)
    // Only allow http: and https:
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return false
    }

    let hostname = parsed.hostname.toLowerCase()
    if (hostname.startsWith('[') && hostname.endsWith(']')) {
      hostname = hostname.substring(1, hostname.length - 1)
    }

    // Block localhost, loopback, and local/private domains explicitly
    if (
      hostname === 'localhost' ||
      hostname === 'localhost.localdomain' ||
      hostname === 'loopback' ||
      hostname.endsWith('.local') ||
      hostname.endsWith('.internal')
    ) {
      return false
    }

    // Check if hostname itself is an IP address, if so, check if private
    if (isPrivateIp(hostname)) {
      return false
    }

    // Resolve hostname to check actual IP
    try {
      const lookupResult = await dns.promises.lookup(hostname, { all: true })
      for (const addr of lookupResult) {
        if (isPrivateIp(addr.address)) {
          return false
        }
      }
    } catch (e) {
      // If we cannot resolve the hostname, it's safer to block it
      return false
    }

    return true
  } catch (err) {
    return false
  }
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined && typeof req.body.imageUrl === 'string') {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        if (!await isSafeUrl(url)) {
          next(new Error('Blocked illegal SSRF activity'))
          return
        }
        try {
          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
