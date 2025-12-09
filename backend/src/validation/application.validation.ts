import Joi from 'joi'

export const applicationValidation = {
  create: Joi.object({
    // For platform internships
    internship_id: Joi.number().integer().positive().optional(),
    // For manual entries
    is_manual_entry: Joi.boolean().optional(),
    manual_company_name: Joi.string().max(255).when('is_manual_entry', {
      is: true,
      then: Joi.required(),
      otherwise: Joi.optional()
    }),
    manual_position_title: Joi.string().max(255).when('is_manual_entry', {
      is: true,
      then: Joi.required(),
      otherwise: Joi.optional()
    }),
    manual_location: Joi.string().max(255).optional().allow(''),
    manual_application_url: Joi.string().uri().optional().allow(''),
    manual_deadline: Joi.date().iso().optional().allow(null),
    // Common fields
    application_status: Joi.string().valid(
      'applied', 'under_review', 'interview_scheduled', 'interviewed',
      'offered', 'accepted', 'rejected', 'withdrawn'
    ).optional(),
    notes: Joi.string().max(1000).optional().allow(''),
    reminder_date: Joi.date().iso().optional().allow(null)
  }).custom((value, helpers) => {
    // Ensure either internship_id OR manual entry fields are provided
    if (!value.internship_id && !value.is_manual_entry) {
      return helpers.error('any.custom', { 
        message: 'Either internship_id or manual entry fields (is_manual_entry, manual_company_name, manual_position_title) must be provided' 
      })
    }
    if (value.internship_id && value.is_manual_entry) {
      return helpers.error('any.custom', { 
        message: 'Cannot provide both internship_id and manual entry fields' 
      })
    }
    return value
  }),

  update: Joi.object({
    application_status: Joi.string().valid(
      'applied', 'under_review', 'interview_scheduled', 'interviewed',
      'offered', 'accepted', 'rejected', 'withdrawn'
    ).optional(),
    notes: Joi.string().max(1000).optional().allow(''),
    reminder_date: Joi.date().iso().optional().allow(null),
    // Manual entry fields that can be updated
    manual_company_name: Joi.string().max(255).optional(),
    manual_position_title: Joi.string().max(255).optional(),
    manual_location: Joi.string().max(255).optional().allow(''),
    manual_application_url: Joi.string().uri().optional().allow(''),
    manual_deadline: Joi.date().iso().optional().allow(null)
  }).min(1), // At least one field must be provided

  query: Joi.object({
    status: Joi.string().valid(
      'applied', 'under_review', 'interview_scheduled', 'interviewed',
      'offered', 'accepted', 'rejected', 'withdrawn'
    ).optional(),
    limit: Joi.number().integer().min(1).max(100).optional(),
    offset: Joi.number().integer().min(0).optional()
  }),

  reminders: Joi.object({
    days: Joi.number().integer().min(1).max(30).optional()
  }),

  params: {
    id: Joi.object({
      id: Joi.number().integer().positive().required()
    }),
    
    internshipId: Joi.object({
      internshipId: Joi.number().integer().positive().required()
    })
  }
}

export const validateApplication = {
  create: (data: any) => applicationValidation.create.validate(data),
  update: (data: any) => applicationValidation.update.validate(data),
  query: (data: any) => applicationValidation.query.validate(data),
  reminders: (data: any) => applicationValidation.reminders.validate(data),
  params: {
    id: (data: any) => applicationValidation.params.id.validate(data),
    internshipId: (data: any) => applicationValidation.params.internshipId.validate(data)
  }
}