import { Request, Response, NextFunction } from 'express'
import rateLimit from 'express-rate-limit'
import { body, param, query, validationResult, ValidationChain } from 'express-validator'
// @ts-ignore - no type definitions available
import xss from 'xss-clean'
// @ts-ignore - no type definitions available
import hpp from 'hpp'

/**
 * Rate limiting middleware for API endpoints
 * Prevents abuse by limiting the number of requests from a single IP
 */

// General API rate limiter - 100 requests per 15 minutes
export const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // Limit each IP to 100 requests per windowMs
  message: {
    success: false,
    error: {
      code: 'RATE_LIMIT_EXCEEDED',
      message: 'Too many requests from this IP, please try again later'
    }
  },
  standardHeaders: true, // Return rate limit info in the `RateLimit-*` headers
  legacyHeaders: false, // Disable the `X-RateLimit-*` headers
  // Skip rate limiting for health check endpoints
  skip: (req: Request) => req.path === '/health' || req.path === '/api/health'
})

// Strict rate limiter for authentication endpoints - 50 requests per 15 minutes (relaxed for development)
export const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 50, // Limit each IP to 50 login/register attempts per windowMs (increase to 5 in production)
  message: {
    success: false,
    error: {
      code: 'AUTH_RATE_LIMIT_EXCEEDED',
      message: 'Too many authentication attempts, please try again after 15 minutes'
    }
  },
  standardHeaders: true,
  legacyHeaders: false,
  skipSuccessfulRequests: true // Don't count successful requests
})

// Moderate rate limiter for search endpoints - 30 requests per minute
export const searchLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: 30, // Limit each IP to 30 search requests per minute
  message: {
    success: false,
    error: {
      code: 'SEARCH_RATE_LIMIT_EXCEEDED',
      message: 'Too many search requests, please slow down'
    }
  },
  standardHeaders: true,
  legacyHeaders: false
})

// Webhook rate limiter - 100 requests per minute (for external services)
export const webhookLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: 100,
  message: {
    success: false,
    error: {
      code: 'WEBHOOK_RATE_LIMIT_EXCEEDED',
      message: 'Webhook rate limit exceeded'
    }
  },
  standardHeaders: true,
  legacyHeaders: false
})

/**
 * XSS Protection Middleware
 * Sanitizes user input to prevent cross-site scripting attacks
 */
export const xssProtection = xss()

/**
 * HTTP Parameter Pollution Protection
 * Prevents parameter pollution attacks
 */
export const hppProtection = hpp({
  whitelist: [
    // Allow these parameters to appear multiple times
    'location',
    'skills',
    'work_type',
    'status'
  ]
})

/**
 * Input validation middleware wrapper
 * Validates request data and returns standardized error responses
 */
export const validate = (validations: ValidationChain[]) => {
  return async (req: Request, res: Response, next: NextFunction) => {
    // Run all validations
    await Promise.all(validations.map(validation => validation.run(req)))

    // Check for validation errors
    const errors = validationResult(req)
    if (errors.isEmpty()) {
      return next()
    }

    // Format validation errors
    const formattedErrors = errors.array().map(error => ({
      field: error.type === 'field' ? (error as any).path : 'unknown',
      message: error.msg
    }))

    return res.status(400).json({
      success: false,
      error: {
        code: 'VALIDATION_ERROR',
        message: 'Invalid input data',
        details: formattedErrors
      }
    })
  }
}

/**
 * SQL Injection Prevention
 * Common validation rules to prevent SQL injection
 */
export const sanitizeInput = {
  // Sanitize string input - remove SQL keywords and special characters
  string: (field: string, location: 'body' | 'query' | 'param' = 'body') => {
    const validator = location === 'body' ? body(field) : 
                     location === 'query' ? query(field) : 
                     param(field)
    
    return validator
      .trim()
      .escape()
      .customSanitizer((value: string) => {
        // Remove potential SQL injection patterns
        if (typeof value === 'string') {
          return value.replace(/[;'"\\]/g, '')
        }
        return value
      })
  },

  // Sanitize email input
  email: (field: string, location: 'body' | 'query' = 'body') => {
    const validator = location === 'body' ? body(field) : query(field)
    return validator
      .trim()
      .normalizeEmail()
      .isEmail()
      .withMessage('Invalid email format')
  },

  // Sanitize integer input
  integer: (field: string, location: 'body' | 'query' | 'param' = 'body') => {
    const validator = location === 'body' ? body(field) : 
                     location === 'query' ? query(field) : 
                     param(field)
    
    return validator
      .toInt()
      .isInt()
      .withMessage(`${field} must be an integer`)
  },

  // Sanitize boolean input
  boolean: (field: string, location: 'body' | 'query' = 'body') => {
    const validator = location === 'body' ? body(field) : query(field)
    return validator
      .toBoolean()
      .isBoolean()
      .withMessage(`${field} must be a boolean`)
  },

  // Sanitize array input
  array: (field: string, location: 'body' | 'query' = 'body') => {
    const validator = location === 'body' ? body(field) : query(field)
    return validator
      .isArray()
      .withMessage(`${field} must be an array`)
  }
}

/**
 * Content Security Policy Headers
 * Additional security headers beyond helmet defaults
 */
export const securityHeaders = (_req: Request, res: Response, next: NextFunction) => {
  // Prevent clickjacking
  res.setHeader('X-Frame-Options', 'DENY')
  
  // Prevent MIME type sniffing
  res.setHeader('X-Content-Type-Options', 'nosniff')
  
  // Enable XSS filter in browsers
  res.setHeader('X-XSS-Protection', '1; mode=block')
  
  // Referrer policy
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin')
  
  // Permissions policy (formerly Feature-Policy)
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()')
  
  // Content Security Policy
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; " +
    "script-src 'self' 'unsafe-inline'; " +
    "style-src 'self' 'unsafe-inline'; " +
    "img-src 'self' data: https:; " +
    "font-src 'self' data:; " +
    "connect-src 'self'; " +
    "frame-ancestors 'none'; " +
    "base-uri 'self'; " +
    "form-action 'self'"
  )
  
  next()
}

/**
 * Request size limiter
 * Prevents large payload attacks
 */
export const requestSizeLimiter = (req: Request, res: Response, next: NextFunction): Response | void => {
  const contentLength = req.headers['content-length']
  
  if (contentLength) {
    const size = parseInt(contentLength, 10)
    const maxSize = 10 * 1024 * 1024 // 10MB
    
    if (size > maxSize) {
      return res.status(413).json({
        success: false,
        error: {
          code: 'PAYLOAD_TOO_LARGE',
          message: 'Request payload is too large. Maximum size is 10MB'
        }
      })
    }
  }
  
  next()
}

/**
 * Suspicious activity detector
 * Detects and blocks potentially malicious requests
 */
export const suspiciousActivityDetector = (req: Request, res: Response, next: NextFunction): Response | void => {
  const suspiciousPatterns = [
    /(\%27)|(\')|(\-\-)|(\%23)|(#)/i, // SQL injection patterns
    /<script[\s\S]*?>[\s\S]*?<\/script>/gi, // Script tags
    /javascript:/gi, // JavaScript protocol
    /on\w+\s*=/gi, // Event handlers
    /eval\(/gi, // Eval function
    /expression\(/gi, // CSS expressions
    /vbscript:/gi, // VBScript protocol
    /\.\.\/|\.\.\\/, // Directory traversal
    /union.*select/gi, // SQL UNION attacks
    /exec(\s|\+)+(s|x)p\w+/gi // SQL exec commands
  ]

  // Check URL, query parameters, and body for suspicious patterns
  const checkString = JSON.stringify({
    url: req.url,
    query: req.query,
    body: req.body
  })

  for (const pattern of suspiciousPatterns) {
    if (pattern.test(checkString)) {
      console.warn(`Suspicious activity detected from IP ${req.ip}: ${pattern}`)
      
      return res.status(403).json({
        success: false,
        error: {
          code: 'SUSPICIOUS_ACTIVITY',
          message: 'Request blocked due to suspicious activity'
        }
      })
    }
  }

  next()
}

/**
 * CORS configuration with security best practices
 */
export const corsOptions = {
  origin: (origin: string | undefined, callback: (err: Error | null, allow?: boolean) => void): void => {
    const allowedOrigins = process.env.ALLOWED_ORIGINS?.split(',') || [
      'http://localhost:5173',
      'http://localhost:3000'
    ]

    // Allow requests with no origin (mobile apps, Postman, etc.)
    if (!origin) {
      callback(null, true)
      return
    }

    if (allowedOrigins.includes(origin)) {
      callback(null, true)
    } else {
      callback(new Error('Not allowed by CORS'))
    }
  },
  credentials: true,
  optionsSuccessStatus: 200,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With'],
  exposedHeaders: ['RateLimit-Limit', 'RateLimit-Remaining', 'RateLimit-Reset'],
  maxAge: 86400 // 24 hours
}

/**
 * Request logging for security auditing
 */
export const securityLogger = (req: Request, _res: Response, next: NextFunction): void => {
  const logData = {
    timestamp: new Date().toISOString(),
    method: req.method,
    path: req.path,
    ip: req.ip,
    userAgent: req.headers['user-agent'],
    userId: (req as any).user?.id || 'anonymous'
  }

  // Log sensitive operations
  const sensitivePaths = ['/api/auth/login', '/api/auth/register', '/api/auth/change-password']
  if (sensitivePaths.includes(req.path)) {
    console.log('Security audit:', JSON.stringify(logData))
  }

  next()
}
