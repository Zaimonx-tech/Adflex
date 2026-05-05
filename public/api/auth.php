<?php
/**
 * API Routes - Authentication
 * DPTS Web3 Loyalty Platform
 */

namespace DPTS\API;

use DPTS\Services\AuthService;
use DPTS\Core\Security;
use DPTS\Core\Logger;

class AuthAPI {

    /**
     * POST /api/auth/nonce
     * Generate login nonce for wallet signing
     */
    public static function getNonce() {
        try {
            $data = json_decode(file_get_contents('php://input'), true);
            
            if (empty($data['wallet_address'])) {
                return self::error('Wallet address required', 400);
            }

            $authService = new AuthService();
            $nonce = $authService->generateLoginNonce($data['wallet_address']);

            return self::success($nonce);

        } catch (\Exception $e) {
            Logger::error($e->getMessage());
            return self::error($e->getMessage(), 400);
        }
    }

    /**
     * POST /api/auth/verify
     * Verify wallet signature and login
     */
    public static function verify() {
        try {
            $data = json_decode(file_get_contents('php://input'), true);

            $required = ['wallet_address', 'signature', 'nonce', 'message'];
            foreach ($required as $field) {
                if (empty($data[$field])) {
                    return self::error("$field required", 400);
                }
            }

            if (!Security::verifyCSRFToken($data['csrf_token'] ?? '')) {
                return self::error('CSRF token invalid', 403);
            }

            $authService = new AuthService();
            $result = $authService->verifySignature(
                $data['wallet_address'],
                $data['signature'],
                $data['nonce'],
                $data['message']
            );

            // Set session cookie
            setcookie('auth_token', $result['token'], [
                'expires' => time() + SESSION_LIFETIME,
                'path' => '/',
                'httponly' => true,
                'secure' => !APP_DEBUG,
                'samesite' => 'Strict'
            ]);

            return self::success($result);

        } catch (\Exception $e) {
            Logger::error($e->getMessage());
            return self::error($e->getMessage(), 401);
        }
    }

    /**
     * POST /api/auth/logout
     */
    public static function logout() {
        try {
            $headers = getallheaders();
            $token = str_replace('Bearer ', '', $headers['Authorization'] ?? '');

            if (!$token) {
                return self::error('Token required', 400);
            }

            $authService = new AuthService();
            $authService->logout($token);

            setcookie('auth_token', '', ['expires' => time() - 3600]);

            return self::success(['message' => 'Logged out successfully']);

        } catch (\Exception $e) {
            return self::error($e->getMessage(), 400);
        }
    }

    /**
     * GET /api/auth/me
     */
    public static function getMe() {
        try {
            $user = self::getAuthenticatedUser();
            if (!$user) {
                return self::error('Unauthorized', 401);
            }

            return self::success($user);

        } catch (\Exception $e) {
            return self::error($e->getMessage(), 401);
        }
    }

    // Helper methods
    public static function getAuthenticatedUser() {
        $headers = getallheaders();
        $token = str_replace('Bearer ', '', $headers['Authorization'] ?? $_COOKIE['auth_token'] ?? '');

        if (!$token) {
            return null;
        }

        $decoded = Security::verifyJWT($token);
        if (!$decoded) {
            return null;
        }

        return $decoded;
    }

    public static function success($data, $status = 200) {
        http_response_code($status);
        return json_encode(['success' => true, 'data' => $data]);
    }

    public static function error($message, $status = 400) {
        http_response_code($status);
        return json_encode(['success' => false, 'error' => $message]);
    }
}
