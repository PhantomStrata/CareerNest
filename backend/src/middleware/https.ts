import { Request, Response, NextFunction } from 'express'

/**
 * HTTPS Enforcement Middleware
 * Redirects HTTP requests to HTTPS in production
 */
export const enforceHTTPS = (req: Request, res: Response, next: NextFunction): void => {
  // Skip in development
  if (process.env.NODE_ENV !== 'production') {
    return next()
  }

  // Check if request is already HTTPS
  if (req.secure || req.headers['x-forwarded-proto'] === 'https') {
    return next()
  }

  // Redirect to HTTPS
  const httpsUrl = `https://${req.hostname}${req.url}`
  res.redirect(301, httpsUrl)
}

/**
 * Secure cookie configuration
 * Returns cookie options based on environment
 */
export const getSecureCookieOptions = () => {
  const isProduction = process.env.NODE_ENV === 'production'

  return {
    httpOnly: true, // Prevents JavaScript access to cookies
    secure: isProduction, // Only send over HTTPS in production
    sameSite: 'strict' as const, // CSRF protection
    maxAge: 7 * 24 * 60 * 60 * 1000, // 7 days
    path: '/',
    domain: process.env.COOKIE_DOMAIN || undefined
  }
}

/**
 * Secure session cookie configuration
 */
export const getSessionCookieOptions = () => {
  const isProduction = process.env.NODE_ENV === 'production'

  return {
    httpOnly: true,
    secure: isProduction,
    sameSite: 'strict' as const,
    maxAge: 24 * 60 * 60 * 1000, // 24 hours
    path: '/'
  }
}

/**
 * Refresh token cookie configuration
 */
export const getRefreshTokenCookieOptions = () => {
  const isProduction = process.env.NODE_ENV === 'production'

  return {
    httpOnly: true,
    secure: isProduction,
    sameSite: 'strict' as const,
    maxAge: 30 * 24 * 60 * 60 * 1000, // 30 days
    path: '/api/auth/refresh-token' // Only send to refresh endpoint
  }
}

/**
 * Clear cookie helper
 */
export const clearCookie = (res: Response, cookieName: string): void => {
  res.clearCookie(cookieName, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    path: '/'
  })
}

/**
 * Set secure cookie helper
 */
export const setSecureCookie = (
  res: Response,
  name: string,
  value: string,
  options?: Partial<ReturnType<typeof getSecureCookieOptions>>
): void => {
  const defaultOptions = getSecureCookieOptions()
  res.cookie(name, value, { ...defaultOptions, ...options })
}
