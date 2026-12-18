import { useEffect, useRef } from 'react';
import {
  installWatermarkGuard,
  type WatermarkGuardHandle,
} from '../utils/watermarkGuard';

export interface AuthorWatermarkProps {
  theme: 'dark' | 'light';
}

export const AuthorWatermark: React.FC<AuthorWatermarkProps> = ({ theme }) => {
  const guardRef = useRef<WatermarkGuardHandle | null>(null);

  useEffect(() => {
    const handle = installWatermarkGuard({ theme });
    guardRef.current = handle;

    return () => {
      handle.dispose();
      guardRef.current = null;
    };
  }, []);

  useEffect(() => {
    guardRef.current?.updateTheme(theme);
  }, [theme]);

  return null;
};

export default AuthorWatermark;
