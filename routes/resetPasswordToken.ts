/*
 * Fix #9 (proper fix): one-time, time-limited password reset tokens.
 *
 * Security-question resets are weak because the answer is a fixed secret that can be
 * guessed or researched (e.g. Bender's answer was documented on a public wiki). This
 * replaces that flow with a random, single-use token that expires quickly and is sent
 * out-of-band to the account's email, so brute force and OSINT both fail.
 *
 * There is no mail server in this environment, so the reset link is written to the
 * server log instead of emailed. In production the link would be emailed, the token
 * store would live in a database or Redis, and the request endpoint would be rate limited.
 * fix by momen
 */
import { randomBytes, createHash } from 'crypto'
import { type Request, type Response, type NextFunction } from 'express'

import { UserModel } from '../models/user'

const TOKEN_TTL_MS = 15 * 60 * 1000 // tokens expire 15 minutes after being issued

interface ResetEntry { userId: number, expiresAt: number }

// key = sha256(token); we store a hash, never the raw token, so a leak of this map
// does not hand an attacker working tokens.
const resetTokens = new Map<string, ResetEntry>()

function hashToken(token: string): string {
    return createHash('sha256').update(token).digest('hex')
}

export function requestPasswordReset() {
    return async ({ body }: Request, res: Response, next: NextFunction) => {
        try {
            const email = body.email
            // Always respond identically whether or not the account exists, to avoid leaking
            // which emails are registered (user enumeration).
            const genericMessage = 'If an account exists for that email, a reset link has been generated.'
            if (email) {
                const user = await UserModel.findOne({ where: { email } })
                if (user) {
                    const token = randomBytes(32).toString('hex')
                    resetTokens.set(hashToken(token), { userId: user.id, expiresAt: Date.now() + TOKEN_TTL_MS })
                    const link = `/#/reset-password-token?token=${token}`
                    console.log(`[password-reset] reset link for ${email}: ${link}`)
                }
            }
            res.status(200).json({ message: genericMessage })
        } catch (error) {
            next(error)
        }
    }
}

export function resetPasswordWithToken() {
    return async ({ body }: Request, res: Response, next: NextFunction) => {
        try {
            const token = body.token
            const newPassword = body.new
            const repeatPassword = body.repeat
            if (!token) {
                res.status(400).send('Reset token is required.')
                return
            }
            if (!newPassword || newPassword === 'undefined') {
                res.status(401).send('Password cannot be empty.')
                return
            }
            if (newPassword !== repeatPassword) {
                res.status(401).send('New and repeated password do not match.')
                return
            }
            const key = hashToken(token)
            const entry = resetTokens.get(key)
            if (!entry || entry.expiresAt < Date.now()) {
                resetTokens.delete(key) // drop it if it was present but expired
                res.status(401).send('Invalid or expired reset token.')
                return
            }
            const user = await UserModel.findByPk(entry.userId)
            if (!user) {
                resetTokens.delete(key)
                res.status(401).send('Invalid or expired reset token.')
                return
            }
            await user.update({ password: newPassword })
            resetTokens.delete(key) // single use: the token cannot be replayed
            res.status(200).json({ message: 'Password changed.' })
        } catch (error) {
            next(error)
        }
    }
}