<?php

declare(strict_types=1);

namespace SMF\Tests\Unit;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SMF\Authentication\StepUp;
use SMF\Config;

#[CoversClass(StepUp::class)]
final class AuthenticationStepUpTest extends TestCase
{
	private array $session;
	private array $settings;
	private array $get;

	protected function setUp(): void
	{
		$this->session = $_SESSION ?? [];
		$this->settings = Config::$modSettings;
		$this->get = $_GET;
		$_SESSION = [];
		$_GET = [];
		Config::$modSettings['auth_stepup_lifetime'] = 3600;
		Config::$modSettings['auth_credentials_lifetime'] = 300;
		Config::$modSettings['securityDisable_credentials'] = false;
	}

	protected function tearDown(): void
	{
		$_SESSION = $this->session;
		$_GET = $this->get;
		Config::$modSettings = $this->settings;
	}

	public function testCredentialProofDoesNotUnlockAdministration(): void
	{
		$this->assertFalse(StepUp::isSatisfied(StepUp::FOR_CREDENTIALS));
		StepUp::stamp(StepUp::FOR_CREDENTIALS);
		$this->assertTrue(StepUp::isFresh(StepUp::FOR_CREDENTIALS));
		$this->assertFalse(StepUp::isFresh(StepUp::FOR_ADMIN));
		StepUp::forget(StepUp::FOR_CREDENTIALS);
		$this->assertFalse(StepUp::isFresh(StepUp::FOR_CREDENTIALS));
	}

	public function testOlderAdminProofCannotAuthorizeCredentialChanges(): void
	{
		$_SESSION['admin_time'] = time() - 600;
		$this->assertTrue(StepUp::isFresh(StepUp::FOR_ADMIN));
		$this->assertFalse(StepUp::isFresh(StepUp::FOR_CREDENTIALS));
	}

	public function testCredentialProofExpiresAndExplicitOptOutIsHonored(): void
	{
		$_SESSION['credentials_time'] = time() - 301;
		$this->assertFalse(StepUp::isSatisfied(StepUp::FOR_CREDENTIALS));
		Config::$modSettings['securityDisable_credentials'] = true;
		$this->assertTrue(StepUp::isSatisfied(StepUp::FOR_CREDENTIALS));
		$this->assertFalse(StepUp::isFresh(StepUp::FOR_CREDENTIALS));
	}
}
