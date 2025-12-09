import { Router } from 'express'
import { AuthController } from '../controllers/authController'
import { authenticateToken } from '../middleware/auth'
// import { authLimiter } from '../middleware/security' // TODO: Re-enable in production

const router = Router()

// Public routes (no authentication required)
// TODO: Re-enable authLimiter in production for security
router.post('/register', AuthController.register)
router.post('/login', AuthController.login)
router.post('/refresh-token', AuthController.refreshToken)

// Protected routes (authentication required)
router.use(authenticateToken)

router.post('/logout', AuthController.logout)
router.get('/profile', AuthController.getProfile)
router.put('/profile', AuthController.updateProfile)
router.put('/change-password', AuthController.changePassword)
router.put('/skills', AuthController.updateSkills)
router.put('/preferences', AuthController.updatePreferences)

// GDPR compliance routes
router.get('/data/export', AuthController.exportData)
router.delete('/data/delete', AuthController.deleteAccount)
router.get('/data/retention', AuthController.getDataRetention)

export default router