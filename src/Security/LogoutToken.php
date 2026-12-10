<?php

/**
 * Copyright (c) 2026 Vinh Vo. MIT License.
 */

declare(strict_types=1);

namespace Vinh0809it\KeycloakBundle\Security;

/**
 * A back-channel logout token {@see LogoutTokenVerifier} accepted: the session that ended.
 */
final readonly class LogoutToken
{
    /**
     * @param string               $sid      the session that ended, as its access tokens carry it in `sid`
     * @param string|null          $sub      the account it belonged to, when the token names it
     * @param string               $clientId the client the session was signed in to: the token's `aud`
     * @param array<string, mixed> $claims   everything the token holds
     */
    public function __construct(
        public string $sid,
        public ?string $sub,
        public string $clientId,
        public array $claims,
    ) {
    }
}
