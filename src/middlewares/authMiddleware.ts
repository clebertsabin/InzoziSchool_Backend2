import { Request, Response, NextFunction } from 'express';
import { verifyToken } from '../utils/helper';
import { ResponseService } from '../utils/response';
import { Database } from '../database';

// JWT Payload interface - matches the helper.ts structure
interface JWTPayload {
    id: string;
    email: string;
    role: string; // This is role name, not role ID
    jti: string;
    iat?: number;
    exp?: number;
}

interface AuthRequest extends Request {
    user?: {
        id: string;
        email: string;
        roleId: string;
        role: {
            id: string;
            name: string;
        };
        schoolId?: string | undefined;
        firstName?: string | undefined;
        lastName?: string | undefined;
    };
}

export const authenticate = async (req: AuthRequest, res: Response, next: NextFunction) => {
    try {
        const authHeader = req.headers.authorization;

        if (!authHeader) {
            return ResponseService({
                res,
                status: 401,
                success: false,
                message: 'Authorization header missing',
                data: null,
            });
        }

        const token = authHeader.split(' ')[1]; // Bearer <token>
        if (!token) {
            return ResponseService({
                res,
                status: 401,
                success: false,
                message: 'Token missing',
                data: null,
            });
        }

        // Verify token and check blacklist
        const decoded = await verifyToken(token);
        
        // Fetch complete user information with role details
        const user = await Database.User.findByPk(decoded.id, {
            include: [{
                model: Database.Role,
                as: 'role',
                attributes: ['id', 'name']
            }],
            attributes: ['id', 'email', 'firstName', 'lastName', 'roleId', 'schoolId']
        });

        if (!user) {
            return ResponseService({
                res,
                status: 401,
                success: false,
                message: 'User not found',
                data: null,
            });
        }

        // Verify role matches token
        const userRole = (user as any).role;
        if (!userRole || userRole.name !== decoded.role) {
            return ResponseService({
                res,
                status: 401,
                success: false,
                message: 'Token role mismatch',
                data: null,
            });
        }

        // Attach user info to request
        req.user = {
            id: user.id,
            email: user.email,
            roleId: user.roleId,
            role: {
                id: userRole.id,
                name: userRole.name
            },
            schoolId: user.schoolId || undefined, // Convert null to undefined
            firstName: user.firstName,
            lastName: user.lastName
        };

        next();
    } catch (error) {
        console.error('Authentication error:', error);
        return ResponseService({
            res,
            status: 401,
            success: false,
            message: 'Invalid or expired token',
            data: null,
        });
    }
};

// Enhanced role-based access control
export const authorize = (...allowedRoles: string[]) => {
    return (req: AuthRequest, res: Response, next: NextFunction) => {
        try {
            if (!req.user) {
                return ResponseService({
                    res,
                    status: 403,
                    success: false,
                    message: 'Access denied - authentication required',
                    data: null,
                });
            }

            const userRole = req.user.role.name;
            
            if (!allowedRoles.includes(userRole)) {
                return ResponseService({
                    res,
                    status: 403,
                    success: false,
                    message: `Access denied - ${userRole} role is not authorized for this resource`,
                    data: null,
                });
            }

            next();
        } catch (error) {
            console.error('Authorization error:', error);
            return ResponseService({
                res,
                status: 500,
                success: false,
                message: 'Authorization check failed',
                data: null,
            });
        }
    };
};