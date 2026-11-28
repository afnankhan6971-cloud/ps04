import { Request, Response, NextFunction } from 'express';
import { authService } from '../services/authService';
import { AuthenticatedRequest } from '../types';

export class AuthController {
  public async register(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { email, password, full_name } = req.body;
      if (!email || !password || !full_name) {
        res.status(400).json({
          error: {
            code: 'VALIDATION_ERROR',
            message: 'Email, password, and full name are required',
          },
        });
        return;
      }

      const result = await authService.register(email, password, full_name);
      res.status(201).json({
        data: result,
      });
    } catch (err) {
      next(err);
    }
  }

  public async login(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { email, password } = req.body;
      if (!email || !password) {
        res.status(400).json({
          error: {
            code: 'VALIDATION_ERROR',
            message: 'Email and password are required',
          },
        });
        return;
      }

      const result = await authService.login(email, password);
      res.status(200).json({
        data: result,
      });
    } catch (err) {
      next(err);
    }
  }

  public async me(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      const user = await authService.me(req.user!.id);
      res.status(200).json({
        data: { user },
      });
    } catch (err) {
      next(err);
    }
  }

  public async logout(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      const authHeader = req.headers.authorization;
      const token = authHeader?.split(' ')[1];
      if (token) {
        await authService.logout(token);
      }
      res.status(200).json({
        data: { message: 'Successfully logged out' },
      });
    } catch (err) {
      next(err);
    }
  }
}

export const authController = new AuthController();
