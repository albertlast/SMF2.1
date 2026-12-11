<?php

/**
 * Simple Machines Forum (SMF)
 *
 * @package SMF
 * @author Simple Machines https://www.simplemachines.org
 * @copyright 2026 Simple Machines and individual contributors
 * @license https://www.simplemachines.org/about/smf/license.php BSD
 *
 * @version 3.0 Alpha 4
 */

declare(strict_types=1);

namespace SMF\Tests\Unit;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SMF\Actions\AuthExternal;
use SMF\Authentication\StepUp;
use SMF\Config;

#[CoversClass(AuthExternal::class)]
#[CoversClass(StepUp::class)]
final class ExternalAccountLinkTest extends TestCase
{
	/**
	 * Only an explicit linking flow for the current member with fresh proof
	 * may attach a provider credential.
	 */
	public function testLinkAuthorization(): void
	{
		$settings = Config::$modSettings;
		$session = $_SESSION ?? [];
		$get = $_GET;

		try {
			Config::$modSettings['auth_credentials_lifetime'] = 300;
			Config::$modSettings['securityDisable_credentials'] = false;
			$_SESSION = ['credentials_time' => time()];
			unset($_GET['xml']);

			$check = new \ReflectionMethod(AuthExternal::class, 'isLinkAuthorized');

			$this->assertTrue($check->invoke(null, ['link_member' => 10], 10));
			$this->assertFalse($check->invoke(null, [], 10));
			$this->assertFalse($check->invoke(null, ['link_member' => 10], 11));
			$this->assertFalse($check->invoke(null, ['link_member' => 10], 0));

			$_SESSION = [];
			$this->assertFalse($check->invoke(null, ['link_member' => 10], 10));

			$_SESSION = ['credentials_time' => time() - 301];
			$this->assertFalse($check->invoke(null, ['link_member' => 10], 10));

			// The legacy XML grace must not extend credential-management proof.
			$_GET['xml'] = 1;
			$this->assertFalse($check->invoke(null, ['link_member' => 10], 10));

			// Preserve the explicit administrator opt-out, but not the member binding.
			Config::$modSettings['securityDisable_credentials'] = true;
			$this->assertTrue($check->invoke(null, ['link_member' => 10], 10));
			$this->assertFalse($check->invoke(null, [], 10));
			$this->assertFalse($check->invoke(null, ['link_member' => 10], 11));
		} finally {
			Config::$modSettings = $settings;
			$_SESSION = $session;
			$_GET = $get;
		}
	}
}
