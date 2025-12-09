import { body, query } from 'express-validator'
import { validate, sanitizeInput } from './security'

/**
 * Validation middleware for authentication routes
 */
export const authValidation = {
  register: validate([
    sanitizeInput.email('email', 'body'),
    body('password')
      .isLength({ min: 8, max: 128 })
      .withMessage('Password must be between 8 and 128 characters')
      .matches(/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]/)
      .withMessage('Password must contain uppercase, lowercase, number, and special character'),
    sanitizeInput.string('first_name', 'body')
      .isLength({ min: 1, max: 50 })
      .withMessage('First name must be between 1 and 50 characters'),
    sanitizeInput.string('last_name', 'body')
      .isLength({ min: 1, max: 50 })
      .withMessage('Last name must be between 1 and 50 characters'),
    body('phone')
      .optional()
      .matches(/^[+]?[1-9]\d{1,14}$/)
      .withMessage('Invalid phone number format'),
    sanitizeInput.string('location', 'body')
      .optional()
      .isLength({ max: 255 })
      .withMessage('Location must not exceed 255 characters')
  ]),

  login: validate([
    sanitizeInput.email('email', 'body'),
    body('password')
      .notEmpty()
      .withMessage('Password is required')
  ]),

  updateProfile: validate([
    sanitizeInput.string('first_name', 'body')
      .optional()
      .isLength({ min: 1, max: 50 })
      .withMessage('First name must be between 1 and 50 characters'),
    sanitizeInput.string('last_name', 'body')
      .optional()
      .isLength({ min: 1, max: 50 })
      .withMessage('Last name must be between 1 and 50 characters'),
    body('phone')
      .optional()
      .matches(/^[+]?[1-9]\d{1,14}$/)
      .withMessage('Invalid phone number format'),
    sanitizeInput.string('location', 'body')
      .optional()
      .isLength({ max: 255 })
      .withMessage('Location must not exceed 255 characters')
  ])
}

/**
 * Validation middleware for internship routes
 */
export const internshipValidation = {
  search: validate([
    sanitizeInput.string('keyword', 'query')
      .optional()
      .isLength({ max: 200 })
      .withMessage('Keyword must not exceed 200 characters'),
    sanitizeInput.string('location', 'query')
      .optional()
      .isLength({ max: 255 })
      .withMessage('Location must not exceed 255 characters'),
    sanitizeInput.string('company', 'query')
      .optional()
      .isLength({ max: 255 })
      .withMessage('Company name must not exceed 255 characters'),
    query('min_stipend')
      .optional()
      .isInt({ min: 0 })
      .withMessage('Minimum stipend must be a positive integer'),
    query('max_stipend')
      .optional()
      .isInt({ min: 0 })
      .withMessage('Maximum stipend must be a positive integer'),
    query('duration')
      .optional()
      .isInt({ min: 1, max: 24 })
      .withMessage('Duration must be between 1 and 24 months'),
    query('work_type')
      .optional()
      .isIn(['remote', 'office', 'hybrid', 'any'])
      .withMessage('Work type must be remote, office, hybrid, or any'),
    query('page')
      .optional()
      .isInt({ min: 1 })
      .withMessage('Page must be a positive integer'),
    query('limit')
      .optional()
      .isInt({ min: 1, max: 100 })
      .withMessage('Limit must be between 1 and 100')
  ]),

  getById: validate([
    sanitizeInput.integer('id', 'param')
      .isInt({ min: 1 })
      .withMessage('Invalid internship ID')
  ])
}

/**
 * Validation middleware for application routes
 */
export const applicationValidation = {
  create: validate([
    body('internship_id')
      .optional()
      .isInt({ min: 1 })
      .withMessage('Invalid internship ID'),
    body('is_manual_entry')
      .optional()
      .isBoolean()
      .withMessage('is_manual_entry must be a boolean'),
    sanitizeInput.string('manual_company_name', 'body')
      .optional()
      .isLength({ max: 255 })
      .withMessage('Company name must not exceed 255 characters'),
    sanitizeInput.string('manual_position_title', 'body')
      .optional()
      .isLength({ max: 255 })
      .withMessage('Position title must not exceed 255 characters'),
    sanitizeInput.string('manual_location', 'body')
      .optional()
      .isLength({ max: 255 })
      .withMessage('Location must not exceed 255 characters'),
    body('manual_application_url')
      .optional()
      .isURL()
      .withMessage('Invalid URL format'),
    body('application_status')
      .optional()
      .isIn(['applied', 'under_review', 'interview_scheduled', 'interviewed', 'offered', 'accepted', 'rejected', 'withdrawn'])
      .withMessage('Invalid application status'),
    sanitizeInput.string('notes', 'body')
      .optional()
      .isLength({ max: 1000 })
      .withMessage('Notes must not exceed 1000 characters')
  ]),

  update: validate([
    sanitizeInput.integer('id', 'param')
      .isInt({ min: 1 })
      .withMessage('Invalid application ID'),
    body('application_status')
      .optional()
      .isIn(['applied', 'under_review', 'interview_scheduled', 'interviewed', 'offered', 'accepted', 'rejected', 'withdrawn'])
      .withMessage('Invalid application status'),
    sanitizeInput.string('notes', 'body')
      .optional()
      .isLength({ max: 1000 })
      .withMessage('Notes must not exceed 1000 characters')
  ]),

  getById: validate([
    sanitizeInput.integer('id', 'param')
      .isInt({ min: 1 })
      .withMessage('Invalid application ID')
  ])
}

/**
 * Validation middleware for recommendation routes
 */
export const recommendationValidation = {
  getRecommendations: validate([
    query('limit')
      .optional()
      .isInt({ min: 1, max: 50 })
      .withMessage('Limit must be between 1 and 50'),
    query('offset')
      .optional()
      .isInt({ min: 0 })
      .withMessage('Offset must be a non-negative integer')
  ])
}

/**
 * Validation middleware for webhook routes
 */
export const webhookValidation = {
  handleWebhook: validate([
    body('event')
      .notEmpty()
      .withMessage('Event type is required'),
    body('data')
      .isObject()
      .withMessage('Data must be an object')
  ]),

  source: validate([
    sanitizeInput.string('source', 'param')
      .isIn(['internshala', 'linkedin', 'indeed', 'glassdoor'])
      .withMessage('Invalid webhook source')
  ])
}
