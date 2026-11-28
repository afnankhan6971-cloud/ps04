import { Response, NextFunction } from 'express';
import { profileService } from '../services/profileService';
import { AuthenticatedRequest } from '../types';

export class ProfileController {
  public async getProfile(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      const profile = await profileService.getProfile(req.user!.id);
      res.status(200).json({
        data: { profile },
      });
    } catch (err) {
      next(err);
    }
  }

  public async updateProfile(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      const profile = await profileService.updateProfile(req.user!.id, req.body);
      res.status(200).json({
        data: { profile },
      });
    } catch (err) {
      next(err);
    }
  }
}

export const profileController = new ProfileController();
