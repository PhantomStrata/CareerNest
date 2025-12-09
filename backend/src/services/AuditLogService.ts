import { pool } from '../config/database'

/**
 * Audit Log Service
 * Tracks sensitive operations for security and compliance
 */

export interface AuditLogEntry {
  user_id?: number | undefined
  action: string
  resource_type: string
  resource_id?: string | undefined
  ip_address?: string | undefined
  user_agent?: string | undefined
  details?: Record<string, any> | undefined
  status: 'success' | 'failure'
  error_message?: string | undefined
}

export class AuditLogService {
  /**
   * Log a sensitive operation
   */
  static async log(entry: AuditLogEntry): Promise<void> {
    try {
      const query = `
        INSERT INTO audit_logs (
          user_id,
          action,
          resource_type,
          resource_id,
          ip_address,
          user_agent,
          details,
          status,
          error_message,
          created_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())
      `

      const values = [
        entry.user_id || null,
        entry.action,
        entry.resource_type,
        entry.resource_id || null,
        entry.ip_address || null,
        entry.user_agent || null,
        entry.details ? JSON.stringify(entry.details) : null,
        entry.status,
        entry.error_message || null
      ]

      await pool.query(query, values)
    } catch (error) {
      // Don't throw errors from audit logging to avoid breaking the main flow
      console.error('Failed to write audit log:', error)
    }
  }

  /**
   * Log user authentication attempt
   */
  static async logAuth(
    action: 'login' | 'logout' | 'register' | 'password_change',
    userId: number | undefined,
    status: 'success' | 'failure',
    ipAddress?: string,
    userAgent?: string,
    errorMessage?: string
  ): Promise<void> {
    await this.log({
      user_id: userId,
      action,
      resource_type: 'user',
      resource_id: userId?.toString(),
      ip_address: ipAddress,
      user_agent: userAgent,
      status,
      error_message: errorMessage
    })
  }

  /**
   * Log data access
   */
  static async logDataAccess(
    action: 'read' | 'export' | 'delete',
    userId: number,
    resourceType: string,
    resourceId?: string,
    ipAddress?: string,
    details?: Record<string, any>
  ): Promise<void> {
    await this.log({
      user_id: userId,
      action: `data_${action}`,
      resource_type: resourceType,
      resource_id: resourceId,
      ip_address: ipAddress,
      details,
      status: 'success'
    })
  }

  /**
   * Log profile update
   */
  static async logProfileUpdate(
    userId: number,
    changes: string[],
    ipAddress?: string
  ): Promise<void> {
    await this.log({
      user_id: userId,
      action: 'profile_update',
      resource_type: 'user',
      resource_id: userId.toString(),
      ip_address: ipAddress,
      details: { fields_updated: changes },
      status: 'success'
    })
  }

  /**
   * Get audit logs for a user
   */
  static async getUserLogs(
    userId: number,
    limit: number = 50,
    offset: number = 0
  ): Promise<any[]> {
    const query = `
      SELECT 
        id,
        action,
        resource_type,
        resource_id,
        ip_address,
        details,
        status,
        created_at
      FROM audit_logs
      WHERE user_id = $1
      ORDER BY created_at DESC
      LIMIT $2 OFFSET $3
    `

    const result = await pool.query(query, [userId, limit, offset])
    return result.rows
  }

  /**
   * Get recent security events
   */
  static async getSecurityEvents(
    limit: number = 100
  ): Promise<any[]> {
    const query = `
      SELECT 
        id,
        user_id,
        action,
        resource_type,
        ip_address,
        status,
        error_message,
        created_at
      FROM audit_logs
      WHERE action IN ('login', 'logout', 'register', 'password_change', 'data_export', 'data_delete')
      ORDER BY created_at DESC
      LIMIT $1
    `

    const result = await pool.query(query, [limit])
    return result.rows
  }

  /**
   * Get failed login attempts for an IP
   */
  static async getFailedLoginAttempts(
    ipAddress: string,
    timeWindowMinutes: number = 15
  ): Promise<number> {
    const query = `
      SELECT COUNT(*) as count
      FROM audit_logs
      WHERE action = 'login'
        AND status = 'failure'
        AND ip_address = $1
        AND created_at > NOW() - INTERVAL '${timeWindowMinutes} minutes'
    `

    const result = await pool.query(query, [ipAddress])
    return parseInt(result.rows[0]?.count || '0', 10)
  }
}
