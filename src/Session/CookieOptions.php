<?php

/**
 * Copyright (c) 2026 Vinh Vo. MIT License.
 */

declare(strict_types=1);

namespace Vinh0809it\KeycloakBundle\Session;

/**
 * Where one session cookie lives. An empty domain (an unset env var) means host-only.
 */
final readonly class CookieOptions
{
    public ?string $domain;
    /** @var 'lax'|'strict'|'none' */
    public string $sameSite;

    public function __construct(
        public string $name,
        public string $path = '/',
        ?string $domain = null,
        string $sameSite = 'lax',
    ) {
        $this->domain = '' === (string) $domain ? null : $domain;
        $sameSite = strtolower($sameSite);
        $this->sameSite = match ($sameSite) {
            'lax', 'strict', 'none' => $sameSite,
            default => throw new \InvalidArgumentException(\sprintf('A cookie\'s SameSite is lax, strict or none, not "%s".', $sameSite)),
        };
    }
}
