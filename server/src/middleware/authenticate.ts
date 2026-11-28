import { Response, NextFunction } from 'express';
import { supabaseAdapter } from '../adapters/supabaseAdapter';
import { AuthenticatedRequest, AuthenticatedUser } from '../types';

export const authenticate = async (
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> => {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({
      error: {
        code: 'UNAUTHORIZED',
        message: 'Authentication token missing or invalid',
      },
    });
    return;
  }

  const token = authHeader.split(' ')[1];

  try {
    const client = supabaseAdapter.getClient();
    const { data: { user }, error } = await client.auth.getUser(token);

    if (error || !user) {
      res.status(401).json({
        error: {
          code: 'INVALID_TOKEN',
          message: 'The provided access token has expired or is invalid',
        },
      });
      return;
    }

    const authenticatedUser: AuthenticatedUser = {
      id: user.id,
      email: user.email || '',
      role: user.role,
    };

    req.user = authenticatedUser;
    next();
  } catch (err) {
    res.status(401).json({
      error: {
        code: 'INVALID_TOKEN',
        message: 'The provided access token has expired or is invalid',
      },
    });
  }
};
