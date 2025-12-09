import { pool } from '../config/database'
import { UserModel, UserSkillModel, UserPreferencesModel } from '../models/User'
import { UserApplicationModel } from '../models/UserApplication'
import { AuditLogService } from './AuditLogService'

/**
 * GDPR Compliance Service
 * Handles user data export and deletion requests
 */

export interface UserDataExport {
  user: any
  skills: any[]
  preferences: any
  applications: any[]
  audit_logs: any[]
  export_date: string
}

export class GDPRService {
  /**
   * Export all user data (GDPR Article 15 - Right of Access)
   */
  static async exportUserData(userId: number, ipAddress?: string): Promise<UserDataExport> {
    try {
      // Get user profile
      const user = await UserModel.findById(userId)
      if (!user) {
        throw new Error('User not found')
      }

      // Get user skills
      const skills = await UserSkillModel.findByUserId(userId)

      // Get user preferences
      const preferences = await UserPreferencesModel.findByUserId(userId)

      // Get user applications
      const applicationsResult = await UserApplicationModel.findByUserIdWithInternships(userId)
      const applications = applicationsResult.applications || []

      // Get audit logs
      const auditLogs = await AuditLogService.getUserLogs(userId, 1000)

      // User data is already sanitized (UserPublic type doesn't include password_hash)
      const sanitizedUser = user

      const exportData: UserDataExport = {
        user: sanitizedUser,
        skills,
        preferences,
        applications,
        audit_logs: auditLogs,
        export_date: new Date().toISOString()
      }

      // Log the data export
      await AuditLogService.logDataAccess(
        'export',
        userId,
        'user_data',
        userId.toString(),
        ipAddress,
        { data_types: ['profile', 'skills', 'preferences', 'applications', 'audit_logs'] }
      )

      return exportData
    } catch (error) {
      console.error('Error exporting user data:', error)
      throw new Error('Failed to export user data')
    }
  }

  /**
   * Delete all user data (GDPR Article 17 - Right to Erasure)
   * This performs a hard delete of all user data
   */
  static async deleteUserData(userId: number, ipAddress?: string): Promise<void> {
    const client = await pool.connect()

    try {
      await client.query('BEGIN')

      // Log the deletion request before deleting
      await AuditLogService.logDataAccess(
        'delete',
        userId,
        'user_data',
        userId.toString(),
        ipAddress,
        { deletion_type: 'complete', reason: 'user_request' }
      )

      // Delete user applications
      await client.query('DELETE FROM user_applications WHERE user_id = $1', [userId])

      // Delete user preferences
      await client.query('DELETE FROM user_preferences WHERE user_id = $1', [userId])

      // Delete user skills
      await client.query('DELETE FROM user_skills WHERE user_id = $1', [userId])

      // Delete update notifications
      await client.query('DELETE FROM update_notifications WHERE user_id = $1', [userId])

      // Anonymize audit logs (keep for compliance but remove user link)
      await client.query(
        'UPDATE audit_logs SET user_id = NULL, details = NULL WHERE user_id = $1',
        [userId]
      )

      // Delete user account
      await client.query('DELETE FROM users WHERE id = $1', [userId])

      await client.query('COMMIT')

      console.log(`User ${userId} data deleted successfully`)
    } catch (error) {
      await client.query('ROLLBACK')
      console.error('Error deleting user data:', error)
      throw new Error('Failed to delete user data')
    } finally {
      client.release()
    }
  }

  /**
   * Anonymize user data (soft delete - keeps data but removes PII)
   * Alternative to hard delete for cases where we need to keep some data
   */
  static async anonymizeUserData(userId: number, ipAddress?: string): Promise<void> {
    const client = await pool.connect()

    try {
      await client.query('BEGIN')

      // Log the anonymization request
      await AuditLogService.logDataAccess(
        'delete',
        userId,
        'user_data',
        userId.toString(),
        ipAddress,
        { deletion_type: 'anonymization', reason: 'user_request' }
      )

      // Anonymize user profile
      await client.query(
        `UPDATE users 
         SET email = $1,
             first_name = 'Deleted',
             last_name = 'User',
             phone = NULL,
             location = NULL,
             is_active = false,
             email_verified = false
         WHERE id = $2`,
        [`deleted_user_${userId}@anonymized.local`, userId]
      )

      // Delete user skills
      await client.query('DELETE FROM user_skills WHERE user_id = $1', [userId])

      // Delete user preferences
      await client.query('DELETE FROM user_preferences WHERE user_id = $1', [userId])

      // Keep applications but remove notes
      await client.query(
        'UPDATE user_applications SET notes = NULL WHERE user_id = $1',
        [userId]
      )

      // Anonymize audit logs
      await client.query(
        'UPDATE audit_logs SET details = NULL WHERE user_id = $1',
        [userId]
      )

      await client.query('COMMIT')

      console.log(`User ${userId} data anonymized successfully`)
    } catch (error) {
      await client.query('ROLLBACK')
      console.error('Error anonymizing user data:', error)
      throw new Error('Failed to anonymize user data')
    } finally {
      client.release()
    }
  }

  /**
   * Check if user has pending data requests
   */
  static async hasPendingDataRequest(userId: number): Promise<boolean> {
    const query = `
      SELECT COUNT(*) as count
      FROM audit_logs
      WHERE user_id = $1
        AND action IN ('data_export', 'data_delete')
        AND created_at > NOW() - INTERVAL '30 days'
    `

    const result = await pool.query(query, [userId])
    return parseInt(result.rows[0]?.count || '0', 10) > 0
  }

  /**
   * Get data retention information
   */
  static async getDataRetentionInfo(userId: number): Promise<any> {
    const user = await UserModel.findById(userId)
    if (!user) {
      throw new Error('User not found')
    }

    const skills = await UserSkillModel.findByUserId(userId)
    const applicationsResult = await UserApplicationModel.findByUserIdWithInternships(userId)
    const applications = applicationsResult.applications || []

    return {
      account_created: user.created_at,
      last_updated: user.updated_at,
      data_categories: {
        profile: true,
        skills: skills.length > 0,
        applications: applications.length > 0,
        audit_logs: true
      },
      retention_period: '2 years from last activity',
      can_request_deletion: true,
      can_request_export: true
    }
  }
}
