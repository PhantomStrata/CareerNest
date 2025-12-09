import CryptoJS from 'crypto-js'

/**
 * Encryption utility for sensitive data at rest
 * Uses AES-256 encryption for data protection
 */

const ENCRYPTION_KEY = process.env.ENCRYPTION_KEY || 'default-encryption-key-change-in-production'

if (ENCRYPTION_KEY === 'default-encryption-key-change-in-production' && process.env.NODE_ENV === 'production') {
  console.error('WARNING: Using default encryption key in production! Set ENCRYPTION_KEY environment variable.')
}

/**
 * Encrypt sensitive data
 * @param data - Plain text data to encrypt
 * @returns Encrypted string
 */
export function encrypt(data: string): string {
  if (!data) {
    return data
  }
  
  try {
    const encrypted = CryptoJS.AES.encrypt(data, ENCRYPTION_KEY).toString()
    return encrypted
  } catch (error) {
    console.error('Encryption error:', error)
    throw new Error('Failed to encrypt data')
  }
}

/**
 * Decrypt sensitive data
 * @param encryptedData - Encrypted string
 * @returns Decrypted plain text
 */
export function decrypt(encryptedData: string): string {
  if (!encryptedData) {
    return encryptedData
  }
  
  try {
    const decrypted = CryptoJS.AES.decrypt(encryptedData, ENCRYPTION_KEY)
    const plainText = decrypted.toString(CryptoJS.enc.Utf8)
    
    if (!plainText) {
      throw new Error('Decryption resulted in empty string')
    }
    
    return plainText
  } catch (error) {
    console.error('Decryption error:', error)
    throw new Error('Failed to decrypt data')
  }
}

/**
 * Hash sensitive data (one-way)
 * Useful for data that needs to be compared but not retrieved
 * @param data - Data to hash
 * @returns Hashed string
 */
export function hash(data: string): string {
  if (!data) {
    return data
  }
  
  try {
    return CryptoJS.SHA256(data).toString()
  } catch (error) {
    console.error('Hashing error:', error)
    throw new Error('Failed to hash data')
  }
}

/**
 * Encrypt object fields
 * @param obj - Object with fields to encrypt
 * @param fields - Array of field names to encrypt
 * @returns Object with encrypted fields
 */
export function encryptFields<T extends Record<string, any>>(
  obj: T,
  fields: (keyof T)[]
): T {
  const result = { ...obj }
  
  for (const field of fields) {
    if (result[field] && typeof result[field] === 'string') {
      result[field] = encrypt(result[field] as string) as any
    }
  }
  
  return result
}

/**
 * Decrypt object fields
 * @param obj - Object with encrypted fields
 * @param fields - Array of field names to decrypt
 * @returns Object with decrypted fields
 */
export function decryptFields<T extends Record<string, any>>(
  obj: T,
  fields: (keyof T)[]
): T {
  const result = { ...obj }
  
  for (const field of fields) {
    if (result[field] && typeof result[field] === 'string') {
      try {
        result[field] = decrypt(result[field] as string) as any
      } catch (error) {
        console.error(`Failed to decrypt field ${String(field)}:`, error)
        // Keep the encrypted value if decryption fails
      }
    }
  }
  
  return result
}

/**
 * Mask sensitive data for logging
 * @param data - Data to mask
 * @param visibleChars - Number of characters to show at start and end
 * @returns Masked string
 */
export function maskSensitiveData(data: string, visibleChars: number = 4): string {
  if (!data || data.length <= visibleChars * 2) {
    return '***'
  }
  
  const start = data.substring(0, visibleChars)
  const end = data.substring(data.length - visibleChars)
  const masked = '*'.repeat(Math.max(data.length - visibleChars * 2, 3))
  
  return `${start}${masked}${end}`
}
