<?php

/**
 * Copyright (c) 2026 Vinh Vo. MIT License.
 */

declare(strict_types=1);

namespace Vinh0809it\KeycloakBundle\Tests\Unit\Session;

use PHPUnit\Framework\TestCase;
use Vinh0809it\KeycloakBundle\Session\CookieOptions;

final class CookieOptionsTest extends TestCase
{
    public function testSameSiteIsOneBrowsersKnowWhateverItsCase(): void
    {
        self::assertSame('strict', (new CookieOptions('a', '/', null, 'Strict'))->sameSite);
        self::assertSame('none', (new CookieOptions('a', '/', null, 'NONE'))->sameSite);
    }

    public function testAnUnknownSameSiteIsRefused(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        new CookieOptions('a', '/', null, 'relaxed');
    }

    public function testAnEmptyDomainIsHostOnly(): void
    {
        self::assertNull((new CookieOptions('a', '/', ''))->domain);
    }
}
