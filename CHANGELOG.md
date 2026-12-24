# Changelog

## v1.34.0

### Changed
- `login-throttling` names a route `loadRoutesFrom()` loads in an `api` group an API authentication route, so its High finding rehashes and fails a default `fail_on: high` build (#1047)

### Fixed
- `authentication-authorization`, `csrf-protection` and `login-throttling` credit a registrar or path held in a variable when a `require` comes only after the group using it (#1024)
- `csrf-protection` no longer reports axios write calls, which send the XSRF token on their own (#1043)
- `csrf-protection` credits an `X-XSRF-TOKEN` header, a `$.ajaxSetup()` CSRF header and a `FormData` built from a form (#1043)
- `csrf-protection` reports a `$except` list with several catch-all entries, or a repeated broad pattern, once instead of once per entry (#1030)
- `debug-mode`, `method-length` and `missing-database-transactions` skip a `test/` directory at the project root, as they skip `tests/` (#1014)
- `debug-mode`, `eloquent-n-plus-one`, `method-length`, `missing-database-transactions` and `missing-docblock` resolve `..` in a `paths` entry before classifying its files, so `database/migrations/../../app` is analyzed, which fails a default `fail_on: high` build (#1014)
- `login-throttling` credits a throttle in a route's action array `middleware` key, and reads its `uses` key as the controller (#1048)
- `login-throttling` reports a login route whose action array `middleware` replaces a chained throttle, or whose `excluded_middleware` drops a group's, which fails a default `fail_on: high` build (#1048)
- `login-throttling` credits a `loadRoutesFrom()` call inside a throttled provider group as it credits a `require` of the file (#1047)
- `login-throttling` matches `auth` in a route URI only as a whole word, so `/authors` or a GET `/oauth/clients` is not a login route (#1042)
- `login-throttling` never reads an API GET route, or `token` inside a longer path segment, as a login route, such as a Socialite callback or `/personal-access-tokens` (#1045)
- `login-throttling` credits a closure held in a variable and run in a throttled group inside the same loop body (#1019)
- `mixed-query-builder-eloquent` skips seeders, factories and migrations, so a seeder that clears a table with `DB::table()` and refills it through its model is not reported (#1046)
- `silent-failure` no longer reports an `@` call whose result is checked for failure, such as `$image = @imagecreatefromstring($bytes)` followed by `if ($image === false)` (#1049)

## v1.33.0

### Changed
- `autoloader-optimization` judges the dump by the classes `dump-autoload -o` would add, so its High finding becomes Low when every root class is excluded, absent or unparseable (#991)
- `autoloader-optimization` matches `exclude-from-classmap` per file as Composer does, so its High finding becomes Low when the exclusions cover every class (#991)
- `autoloader-optimization` reads `autoload-dev` rules on a dev install, so its High finding becomes Low when they add no class (#991)
- `autoloader-optimization` ignores a stale `vendor/` beside the configured vendor directory, so its High finding becomes Low (#991)
- `autoloader-optimization` grades a plain dump holding dependency, dev or root `classmap` classes under a root rule High instead of Low, which fails a default `fail_on: high` build (#991)
- `autoloader-optimization` grades `autoload-dev` classes a dev install or dev dump would add High instead of Low, which fails a default `fail_on: high` build (#991)
- `autoloader-optimization` no longer counts a classmap entry whose path holds a NUL byte, so its Low finding becomes High and fails a default `fail_on: high` build (#991)
- `csrf-protection` grades removing the CSRF alias from the web group Critical instead of High, so its finding rehashes and fails a default `fail_on: high` build (#985)
- `csrf-protection` reports replacing the CSRF alias in the web group as replaced, not redefined, so its High finding rehashes and fails a default `fail_on: high` build (#985)
- `csrf-protection` grades replacing the CSRF middleware with a list it can read High instead of Medium, which fails a default `fail_on: high` build (#985)
- `csrf-protection` grades replacing the CSRF middleware with an alias it cannot resolve Medium instead of High (#985)
- `csrf-protection` reports a route excluding the CSRF middleware as excluded, not missing `web`, so its High finding rehashes and fails a default `fail_on: high` build (#977, #985)

### Fixed
- `authentication-authorization` no longer reports a route on a registrar that adds `auth`, held off a group callback's router (#977)
- `authentication-authorization` reports a route on such a registrar when the registrar excludes `auth`, which fails a default `fail_on: high` build (#977)
- `autoloader-optimization` follows `config.vendor-dir` and `COMPOSER_VENDOR_DIR` instead of skipping, so an unoptimized dump there fails a default `fail_on: high` build (#991)
- `autoloader-optimization` skips a vendor directory path holding a NUL byte instead of reporting it (#991)
- `autoloader-optimization` skips a project whose configured vendor directory holds no dump instead of reading a stale `vendor/` beside it (#991)
- `autoloader-optimization` reports a classmap file that throws or is unusable as not optimized instead of erroring, which fails a default `fail_on: high` build (#991)
- `autoloader-optimization` names the file a finding was read from in `detected_via`, and recognises `-o` on `install`, `update`, `require` or `remove` and the `dump-autoload` aliases in scripts (#995)
- `cookie` no longer reports `same_site` as weak when `config/session.php` sets it with an expression it cannot read (#1000)
- `cookie` no longer reports a commented-out `EncryptCookies` line when the Kernel registers `EncryptCookies` (#1003)
- `csrf-protection` credits `web` added to a route variable before a `break` or `continue` (#977)
- `csrf-protection` credits a route variable made on a group callback's router whatever the parameter is named (#977)
- `csrf-protection` reports a route variable made on a group callback's router whose group excludes `web`, which fails a default `fail_on: high` build (#977)
- `csrf-protection` credits a web group or custom route that runs the CSRF check through an alias or group registered in `bootstrap/app.php` or a service provider (#985)
- `csrf-protection` no longer reports the CSRF class removed from or replaced in the web group when the finished group still holds it (#985)
- `csrf-protection` no longer reports a web group or route that an entry it cannot read, or a conditional one, may protect (#985)
- `csrf-protection` no longer reports a route under a web group that already lacks the CSRF class, leaving the group's Critical finding (#985)
- `csrf-protection` reports a route that excludes the CSRF middleware through an alias or group, which fails a default `fail_on: high` build (#985)
- `csrf-protection` reports a web group or custom route using an alias named like the CSRF middleware that maps to another class, which fails a default `fail_on: high` build (#985)
- `csrf-protection` reports a web group left without the CSRF class by a later `withMiddleware()` call or its last chained replacement, which fails a default `fail_on: high` build (#985)
- `csrf-protection` reports a middleware name that is a whole number instead of erroring, which fails a default `fail_on: high` build (#985)
- `dev-dependencies-production` reads the vendor directory from `COMPOSER_VENDOR_DIR` before `config.vendor-dir`, which fails a default `fail_on: high` build (#991)
- `env-file-exists` names a broken `.env` symlink's target relative to the project root (#1005)
- `login-throttling` credits a throttle alias set by the last `$middleware->alias()` call or by Kernel `$middlewareAliases` over `$routeMiddleware` (#990)
- `login-throttling` no longer credits a throttle alias a later `$middleware->alias()` call or Kernel `$middlewareAliases` replaces, which fails a default `fail_on: high` build (#990)
- `login-throttling` keeps the framework throttle alias when only a conditional `$middleware->alias()` call replaces it (#990)
- `login-throttling` credits the framework throttle again when a later `$middleware->alias()` call drops a custom `throttle` alias (#990)
- `login-throttling` credits a throttle on a route variable set before a `break` or `continue` (#977)
- `phpstan` and `collection-call-optimization` name project files relative to the project root in their analysis errors, including a run PHPStan aborts (#1005)
- `shield:analyze` writes issue metadata and code snippet files relative to the project root, as `location.file` is (#1005)
- `shield:analyze` honours inline `@shieldci-ignore` comments when run from outside the project root (#1011)
- `shield:analyze --report` hides secret values in uploaded code snippets, messages and metadata, and in failure notifications (#996)

## v1.32.0

### Changed
- Requires `shieldci/analyzers-core ^2.14` (was `^2.8`), for reading plain `.php` views in `csrf-protection` (#966)
- `csrf-protection` reports a form component whose caller omits the token at the caller's line, so its High finding rehashes and fails a default `fail_on: high` build (#966)
- `mass-assignment-vulnerabilities` grades `updateOrCreate()` with a data object's `except()` and request data Critical instead of High, so its finding rehashes and fails a default `fail_on: high` build (#943)
- `mass-assignment-vulnerabilities` grades the request's `except()` merged with a local collection's `all()` High instead of Critical, so its finding rehashes and fails a default `fail_on: high` build (#943)
- `password-security` finds `Password::defaults()` in a second provider under a base path containing brackets, so its Medium finding becomes Low findings (#935)

### Fixed
- `authentication-authorization` no longer grades a route file that `excluded_paths` matches (#937)
- `authentication-authorization` grades an app whose only route files sit in `routes/` subdirectories when `paths` leaves out `routes`, which fails a default `fail_on: high` build (#937)
- `authentication-authorization` no longer reads every file as a controller or form request in a project checked out under a `Controllers` or `Requests` directory (#936)
- `authentication-authorization` keeps a route file's registration `auth` on its routes that exclude nothing, rather than dropping it when one route excludes it (#949, #961)
- `authentication-authorization` no longer reports a static group that loads a file whose every route authenticates (#949)
- `authentication-authorization` matches `public_routes` against the prefix a loading route file applies (#949)
- `authentication-authorization` reports a route file loaded under several prefixes unless `public_routes` lists every URL, which fails a default `fail_on: high` build (#949)
- `authentication-authorization` no longer reports `Auth::user()` access written in a comment (#949)
- `authentication-authorization` reports an `Auth::user()` access whose only null check sits in a comment (#949)
- `authentication-authorization` no longer reads an exclusion of `auth:<guard>` as removing a plain `auth` (#961)
- `authentication-authorization` keeps an `auth:<guard>` group member under an exclusion of `auth` or another guard (#961, #975)
- `authentication-authorization` keeps controller auth whose alias carries a guard under an exclusion of another guard (#975)
- `authentication-authorization` reports controller auth with the guard an excluded alias's value carries, which fails a default `fail_on: high` build (#961)
- `authentication-authorization` reports controller auth under an excluded alias whose value it cannot read, which fails a default `fail_on: high` build (#961)
- `csrf-protection` credits a token in a view the form includes or renders as a component (#966)
- `csrf-protection` no longer reports a form component that renders its slot when its callers pass the token (#966)
- `csrf-protection` credits `@csrf` in any case and a `_token` input after an attribute holding `>` (#966)
- `csrf-protection` no longer ends a form at a `</form>` inside an escaped echo (#966)
- `csrf-protection` reports a form whose token is pushed to a stack or teleported out of it, which fails a default `fail_on: high` build (#966)
- `csrf-protection` no longer counts literal text such as `@@csrf`, `@csrfToken` or an email address as a token, which fails a default `fail_on: high` build (#966)
- `login-throttling` grades route files that load one another under several prefixes instead of exhausting memory, which fails a default `fail_on: high` build (#942)
- `mass-assignment-vulnerabilities` no longer reads `json()` on an HTTP client response as request data (#943)
- `mass-assignment-vulnerabilities` no longer reads `all()` on a collection of literal values as request data (#943)
- `mass-assignment-vulnerabilities` no longer reads `all()` or `except()` on a typed object that cannot be the request as request data (#943)
- `mass-assignment-vulnerabilities` no longer reports `detach()` or `associate()` with a request id (#943)
- `mass-assignment-vulnerabilities` no longer reports a dotted key read from a receiver other than the request as nested mass assignment (#943)
- `mass-assignment-vulnerabilities` no longer reports a request value under a literal key beside a data object's `except()` (#943)
- `password-security` checks a project checked out under a directory named `tests`, `vendor`, `seeders` or `factories`, which fails a default `fail_on: high` build (#935)
- `password-security` no longer reads every file as a rule file in a project checked out under a `Controllers` or `Requests` directory (#935)
- `password-security` no longer reports plain-text storage on a page whose sibling hashes the password under a base path containing brackets (#935)

## v1.31.0

### Changed
- `password-security` reports a weak `password_hash()` cost under a string or integer algorithm id as the cost, so its Critical finding rehashes and fails a default `fail_on: high` build (#912)
- `password-security` grades `password_hash()` given `null` or `0` with options as an Info options notice instead of a Critical unknown algorithm (#912)
- `eloquent-n-plus-one` grades a loop in a file that chunks or eager-loads High instead of Medium in a project checked out under `Console/Commands`, which fails a default `fail_on: high` build (#927)
- `password-security` reports a raw password a local carries into `setAttribute()` or `insertGetId()` at the storing line, so its Critical finding rehashes and fails a default `fail_on: high` build (#919, #922)
- `shield:analyze --baseline` no longer lets an invalid baseline's `dont_report` waive the exit code, which can fail a build that passed before (#894)

### Fixed
- `password-security` no longer reports a raw password written to a model that casts `password` to `hashed` (#900, #922)
- `password-security` no longer reports a raw password that a model's hashing set mutator receives (#922)
- `password-security` no longer reports a password copied from another stored row (#922)
- `password-security` no longer reports a password variable that every assignment hashes (#922)
- `password-security` no longer reports a password in a local variable or array that is only hashed, checked or used to authenticate (#919)
- `password-security` no longer reports the line copying a password into a local beside the line storing it (#919)
- `password-security` no longer reports a weakly hashed password as plain-text storage as well (#919)
- `password-security` reports a raw password stored through `forceFill()`, `setAttribute()`, `setRawAttributes()` or a quiet write, which fails a default `fail_on: high` build (#922)
- `password-security` reports a raw password stored through a builder insert, upsert or `updateOrInsert()`, even on a hashed model, which fails a default `fail_on: high` build (#922)
- `password-security` reads a password from `request()`, the `Request` facade, `string()` or `validated()` as raw when stored or hashed, which fails a default `fail_on: high` build (#922)
- `password-security` reports a raw password written by a nullsafe `update()` on the authenticated user, which fails a default `fail_on: high` build (#922)
- `password-security` reports a missing `Password::defaults()` when the app hashes a password read through `request()`, the `Request` facade, `string()` or `validated()` (#922)
- `password-security` grades a bcrypt or argon2 work factor given as a string, such as from `env()`, or as a float, which fails a default `fail_on: high` build (#912)
- `password-security` grades a `password_hash()` cost or `memory_cost` given as a numeric string or float, which fails a default `fail_on: high` build (#912)
- `password-security` grades a weak `password_hash()` cost passed with named arguments out of order, which fails a default `fail_on: high` build (#912)
- `password-security` no longer reports `password_hash()` given `options:` before `algo:` as an unknown algorithm (#912)
- `password-security` no longer reports `password_hash()` given a string id such as `'2y'`, a legacy integer id or `null` as an unknown algorithm (#912)
- `debug-mode` and `missing-database-transactions` report a class named like a factory or seeder outside `database/` that does not extend one, which fails a default `fail_on: high` build (#927)
- `method-length` and `missing-docblock` report a class named like a factory or seeder outside `database/` that does not extend one (#927)
- `debug-mode` and `missing-database-transactions` report a file ending in `Test.php` outside a `tests` directory, which fails a default `fail_on: high` build (#927)
- `method-length` reports a file ending in `Test.php` outside a `tests` directory (#927)
- `debug-mode`, `eloquent-n-plus-one` and `missing-database-transactions` check a project checked out under a directory named like one they skip, such as `migrations`, which fails a default `fail_on: high` build (#927)
- `method-length` and `missing-docblock` check a project checked out under a directory named like one they skip, such as `migrations` (#927)
- `debug-mode` reports `exit()` in a project checked out under a `Console/Commands` directory (#927)
- `debug-mode`, `eloquent-n-plus-one`, `method-length`, `missing-database-transactions` and `missing-docblock` skip a migration outside its directory that extends Laravel's `Migration` (#927)
- `eloquent-n-plus-one` skips a factory or seeder outside `database/` that extends Laravel's class or a base named like one (#927)
- `debug-mode`, `method-length` and `missing-database-transactions` skip a `tests` or `database/` scaffolding directory at any depth or case, such as `database/seeds` (#927)
- `missing-docblock` skips a `database/` scaffolding directory at any depth or case, such as `database/seeds` (#927)
- `eloquent-n-plus-one` skips `database/seeds` (#927)
- `eloquent-n-plus-one` and `logic-in-blade` check the Blade views of a project checked out under a `vendor` directory, which fails a default `fail_on: high` build (#927, #931)
- `env-call-outside-config`, `service-container-resolution` and `silent-failure` check a project checked out under a directory they skip, such as `tests`, which fails a default `fail_on: high` build (#931)
- `helper-function-abuse` checks a project checked out under a `tests` directory (#931)
- `env-call-outside-config` reports `env()` in a view directory named `config`, which fails a default `fail_on: high` build (#931)
- `service-container-resolution` matches a `whitelist_dirs` entry against whole directory names only, which fails a default `fail_on: high` build (#931)
- `silent-failure` ignores an empty `whitelist_dirs` entry instead of whitelisting every file, which fails a default `fail_on: high` build (#931)
- `silent-failure` matches a `whitelist_dirs` entry written as `./tests`, `/tests`, `tests/`, with backslashes or as the absolute base path (#931)
- `csrf-protection` no longer reads every PHP file as a route file in a project checked out under a `routes` directory (#931)
- `shield:analyze --baseline` reports an invalid baseline on stderr, so `--format=json` output stays parseable (#894)
- `shield:analyze --baseline` skips a baseline `errors` entry that is not a list instead of failing the run (#891)
- `shield:baseline --merge` refuses an existing baseline it cannot read or recognize instead of overwriting it (#891)
- `shield:baseline --merge` drops an `errors` entry that is not a list instead of crashing (#891)
- `shield:analyze` no longer calls an `ignore_errors` id unknown when the analyzer is disabled or filtered out (#917)
- `shield:analyze` warns about an unknown or non-string id in `ci_mode_analyzers` or `ci_mode_exclude_analyzers` instead of ignoring it (#917)
- `shield:analyze` warns that `ci_mode_exclude_analyzers` has no effect while `ci_mode_analyzers` is set (#917)
- `shield:analyze` warns about an `ignore_errors` value that is not an array (#917)
- `shield:analyze` prints an `ignore_errors` key that looks like a console style tag instead of crashing (#917)
- The published `config/shieldci.php` examples name real analyzer ids, so a copied `ignore_errors` rule, CI mode list or baseline pattern entry works (#906)

## v1.30.0

### Fixed
- `authentication-authorization` reports routes without `auth` in a loaded route file under a subdirectory of `routes/`, which fails a default `fail_on: high` build (#883)
- `authentication-authorization` no longer reports a controller's sensitive method that an `auth` route in such a nested route file reaches (#883)
- `login-throttling` credits a login route in a closure held in a variable when every group that runs it throttles (#879)
- `login-throttling` reports a login route in a held closure whose `throttle` the group running it removes, which fails a default `fail_on: high` build (#879)

## v1.29.0

### Fixed
- `authentication-authorization` credits a route action, handler, controller, middleware or `match()` verb list held in a variable assigned in the route file (#869)
- `authentication-authorization` credits `auth` on a handler tuple naming its controller in a string, such as `['App\Http\Controllers\PostController', 'store']` (#869)
- `authentication-authorization` reports `Route::match()` given its verbs in a variable, which fails a default `fail_on: high` build (#869)
- `authentication-authorization` credits `auth` that `middlewareFor()` or the `middleware_for` option gives a resource action (#875)
- `authentication-authorization` credits a resource's `middleware` option holding `auth`, or one it cannot read (#875)
- `authentication-authorization` reads `auth` in a resource's `excluded_middleware` option as an opt-out, like `withoutMiddleware('auth')` (#875)
- `authentication-authorization` keeps a route file's registration `auth` on a resource whose exclusion it cannot read, such as one from `config()` (#875)
- `authentication-authorization` keeps a route file's registration `auth` when a registrar's `withoutMiddleware()` replaces a resource's `excluded_middleware` option (#875)
- `authentication-authorization` reports a resource write action excluded from `auth` by `withoutMiddlewareFor()`, which fails a default `fail_on: high` build (#875)
- `authentication-authorization` reports a resource whose `auth` a later `middleware()` call replaces, which fails a default `fail_on: high` build (#875)
- `authentication-authorization` reports a resource given `auth` as the ignored second argument of `middleware()`, which fails a default `fail_on: high` build (#875)
- `authentication-authorization` reads `RedirectIfAuthenticated`, its App subclasses and a class aliased as `guest` as guest middleware (#877)
- `authentication-authorization` reads `guest` middleware a controller gives a method as making its route a guest route (#877)
- `authentication-authorization` credits a group member given a guard, such as `Authenticate::using('admin')` or `Authenticate::class.':admin'` (#877)
- `authentication-authorization` credits `auth` in a provider's middleware group beside a member it cannot read (#877)
- `authentication-authorization` keeps guarded auth such as `auth:admin` beside an exclusion of `auth`, as the router does (#877)
- `authentication-authorization` reports a `guest` route excluding a class `guest` may resolve to or its parent, such as `RedirectIfAuthenticated`, which fails a default `fail_on: high` build (#877)
- `authentication-authorization` reports a group's routes when `removeFromGroup()` is given a class constant, such as `Mw::AUTH`, which fails a default `fail_on: high` build (#877)

## v1.28.0

### Changed
- `shield:analyze` keeps a fully suppressed result whose check was incomplete a warning instead of a pass, such as an unverified Content-Security-Policy in `xss-vulnerabilities` (#806)
- `phpstan` and `collection-call-optimization` report an error instead of passing when every finding of an incomplete run is suppressed, which fails a default `fail_on: high` build (#806)
- `mass-assignment-vulnerabilities` grades `updateOrCreate()` given `except()` and `all()` Critical instead of High, so its finding rehashes and a baselined one fails a default `fail_on: high` build (#809)
- `frontend-vulnerable-dependencies` audits a pnpm project with `pnpm audit`, so its Medium missing-lock-file finding becomes the advisories found, which can fail a default `fail_on: high` build (#827)
- `authentication-authorization` reads a route excluding `Authenticate::class` from a controller with constructor `auth` as an opt-out, so its Critical finding becomes a Medium `Auth::user()` finding (#858)

### Fixed
- `authentication-authorization` credits `auth` in a middleware group a controller lists in `middleware()` or applies in its constructor (#840)
- `authentication-authorization` credits `auth` a service provider adds to a middleware group, such as through `Route::middlewareGroup()` (#840)
- `authentication-authorization` credits `auth` appended or prepended to the `web` or `api` group in `bootstrap/app.php` (#840)
- `authentication-authorization` credits a middleware group holding authorization middleware such as `can:`, `role:` or `permission:` (#840)
- `authentication-authorization` reports routes in a group whose `auth` is later removed, replaced or changed unreadably, which fails a default `fail_on: high` build (#840)
- `authentication-authorization` applies a route file's registration middleware from another route file, a `$router` group or a namespaced, returned or assigned `require` (#847)
- `authentication-authorization` keeps a route file's registration `auth` beside an exclusion of other middleware, such as `withoutMiddleware('throttle')` (#847)
- `authentication-authorization` credits a route file every load of which authenticates, even under different guards (#847)
- `authentication-authorization` reads the `bootstrap/app.php` configurator when `Illuminate\Foundation\Application` is imported under an alias (#847)
- `authentication-authorization` credits `Authenticate::class`, its subclasses and their aliases in a controller's constructor `middleware()` or `HasMiddleware` list (#858)
- `authentication-authorization` credits `AuthenticateWithBasicAuth` given with parameters in a controller's middleware, through a subclass, an alias or the class name as a string (#858)
- `authentication-authorization` credits each constructor `middleware()` call for the methods its `only()` or `except()` covers, or when that list cannot be read (#858)
- `authentication-authorization` treats a route excluding `Authenticate::class`, or `auth` in its `excluded_middleware`, as an opt-out like `withoutMiddleware('auth')` (#858)
- `authentication-authorization` credits a registrar's `auth` to routes registered on it through nested group closures (#856)
- `authentication-authorization` reports routes registered through nested group closures on a registrar without `auth`, which fails a default `fail_on: high` build (#856)
- `config-outside-config` no longer reports a kebab-case or snake_case identifier, such as a slug holding a year, as a hardcoded API key (#819)
- `config-outside-config` no longer reports a SHA-224 or SHA-384 digest, a `sha384-` integrity value or a digest ending in a newline as a hardcoded API key (#819)
- `config-outside-config` reads `excluded_domains` given as a separated string, and matches entries with a port, path, query, scheme, repeated wildcard or bare IPv6 address (#829)
- `config-outside-config` reads `strict_url_detection` set to a string such as `'false'` or `'off'` as off (#829)
- `frontend-vulnerable-dependencies` matches `ignored_advisories` against GHSA ids and npm advisory numbers, given as strings or integers (#820)
- `frontend-vulnerable-dependencies` warns without an issue when `pnpm audit` cannot run or `pnpm-lock.yaml` misses a declared dependency, instead of reporting a missing lock file (#827)
- `frontend-vulnerable-dependencies` recommends `pnpm install` beside `npm install` and `yarn install` when a project has no lock file (#827)
- `frontend-vulnerable-dependencies` parses a large audit report instead of timing out, so its advisories are reported, which can fail a default `fail_on: high` build (#821)
- `mass-assignment-vulnerabilities` reports request data passed to a model constructor or to `create()` on a query chain, which fails a default `fail_on: high` build (#809)
- `mass-assignment-vulnerabilities` reports request data read through `json()`, `collect()` or `toArray()`, or merged with `array_merge()`, which fails a default `fail_on: high` build (#809)
- `mass-assignment-vulnerabilities` reports every sink on a model named like a facade, such as `App\Models\Event`, which fails a default `fail_on: high` build (#809)
- `mass-assignment-vulnerabilities` no longer reports request data limited to listed keys, such as `$request->all(['name'])` (#809)
- `mass-assignment-vulnerabilities` no longer reports request data passed to a non-model class, such as `Validator::make()` (#809)
- `mass-assignment-vulnerabilities` no longer reports `$guarded = []` on a model whose `$fillable` is listed through constants or inherited from a parent (#802)
- `mass-assignment-vulnerabilities` no longer reports `$guarded = []` restated on a model extending a project `Pivot` base (#802)
- `mass-assignment-vulnerabilities` no longer reports a sensitive field that a `$visible` or `$hidden` list built from constants keeps out of JSON (#802)
- `mass-assignment-vulnerabilities` reports `$guarded` holding an empty constant, or beside an empty `$fillable` constant, which fails a default `fail_on: high` build (#802)
- `mass-assignment-vulnerabilities` reports at Medium a sensitive field that a `$hidden` constant leaves out (#802)
- `mass-assignment-vulnerabilities` runs on projects that keep their models outside `app/Models` instead of being skipped, which fails a default `fail_on: high` build (#814)
- `fillable-foreign-key` reads `#[Fillable]` imported under an alias, which fails a default `fail_on: high` build (#800)
- `fillable-foreign-key` no longer reads a `#[Fillable]` attribute that is not Eloquent's, or arguments Eloquent drops after a leading array (#800, #802)
- `fillable-foreign-key` reads a `$fillable` or `#[Fillable]` list held in or spreading the model's own constant, which fails a default `fail_on: high` build (#802)
- `eloquent-n-plus-one` no longer reports a column that `#[Fillable]` lists through the model's own constant (#802)
- `shield:baseline` no longer adds an analyzer that warned without an issue to `dont_report`, so its later findings still count under `--baseline` (#812)

## v1.27.0

### Changed
- `maintenance-mode-status` asks Laravel whether the application is down, so cache-driver and relocated-storage outages are reported, which can fail a default `fail_on: high` build (#742)
- `maintenance-mode-status` warns at Medium when the maintenance driver cannot answer, such as an unreachable cache store, instead of passing (#742)
- `maintenance-mode-status` no longer runs under `--ci`, since a CI checkout is never in maintenance mode (#742)
- `logic-in-routes` grades a complex read such as `Post::whereIn('id', $ids)->get()` Medium instead of High (#752)
- `logic-in-routes` reports `restore()` as a database write, which can fail a default `fail_on: high` build (#752)
- `logic-in-routes` analyses closures on routes registered through a chain such as `Route::middleware()`, `prefix()` or `name()`, which can fail a default `fail_on: high` build (#753)
- `logic-in-routes` grades static job dispatch, `Artisan` facade calls and `notify()` as business logic, which can fail a default `fail_on: high` build (#756)
- `logic-in-routes` counts writes through `?->`, relation methods such as `sync()`, the signed-in user such as `auth()->user()->update()` and property hops, which can fail a default `fail_on: high` build (#757)
- `logic-in-routes` counts further Eloquent writes, such as `createMany()`, `forceCreate()`, `updateOrFail()` and `saveQuietly()`, which can fail a default `fail_on: high` build (#757)
- `logic-in-routes` counts writes on a models-namespace class named like a utility, such as `App\Models\File::create()`, which can fail a default `fail_on: high` build (#757)
- `logic-in-routes` grades a collection `push($value)` or a first-class callable such as `->delete(...)` on a model chain Medium instead of High (#757)
- `mass-assignment-vulnerabilities` reports `#[Unguarded]` and `#[Guarded([])]` Critical on a direct `Model` or `Authenticatable` subclass with no fillable columns, which can fail a default `fail_on: high` build (#762)
- `logic-in-routes` matches Eloquent write methods regardless of case, such as `->Delete()`, which can fail a default `fail_on: high` build (#770)
- `logic-in-routes` reports writes in query callbacks, on route-bound models, `Auth::guard('api')->user()`, `Request::user()` and model collections, which can fail a default `fail_on: high` build (#778)
- `logic-in-routes` reports reads on route-bound models and `Request::user()`, such as `fn (Post $post) => $post->comments()->get()`, at Low when `allow_simple_reads` is off (#778)
- `logic-in-routes` adds the newly detected write or business logic to an already-reported closure's message, which changes its fingerprint (#756, #757, #770, #778)
- `logic-in-routes` gives a regraded closure, such as a `whereIn()` read chain or a closure that is only a `DB::table()` read, a new message, which changes its fingerprint (#752, #788)
- `logic-in-routes` reads route files under `routes/` that the configured paths leave out, which can fail a default `fail_on: high` build (#794)
- `logic-in-routes` reports a route file that cannot be parsed or read as a Low issue instead of passing (#794)
- `sql-injection` recognises `$request?->input()` and the other nullsafe `$request?->` reads as user input, which can fail a default `fail_on: high` build (#797)

### Fixed
- `logic-in-routes` grades a route closure that is one read chain, such as `fn () => Post::paginate(15)`, as a read instead of High business logic (#752)
- `logic-in-routes` no longer grades a bare `app()` call that reads application information, such as `app()->getLocale()`, as business logic (#755)
- `logic-in-routes` no longer grades a models-namespace class named like a facade, such as `App\Models\Event::find(1)`, as a facade call (#757)
- `mass-assignment-vulnerabilities` no longer reports a model that declares neither `$fillable` nor `$guarded`, since the base `Model` already guards every attribute (#762)
- `mass-assignment-vulnerabilities` reads Eloquent attributes such as `#[Fillable]` through the file's imports, so an aliased import counts and an `App\Attributes\Fillable` does not (#762)
- `mass-assignment-vulnerabilities` reads only the leading array of `#[Fillable]`, as Laravel does, so `#[Fillable(['name'], 'password')]` lists only `name` (#762)
- `mass-assignment-vulnerabilities` no longer reports `$guarded = []` beside a non-empty fillable list, or on a model extending `Pivot` or `MorphPivot` (#762)
- `mass-assignment-vulnerabilities` honours `$visible` and `#[Visible]`, so a sensitive field the allow-list leaves out is not reported as unhidden (#762)
- `mass-assignment-vulnerabilities` no longer checks `$hidden` on a model extending a project base class, unless the model declares its own (#762)
- `logic-in-routes` no longer treats a `*Model` class declared under `app/` without extending Eloquent, such as a view model, as an Eloquent model (#771)
- `logic-in-routes` no longer grades a non-query static call such as `DashboardViewModel::make()` on an unreadable `*Model` class as business logic, unless the closure writes (#771)
- `logic-in-routes` grades a read with a `whereHas()` or `when()` query callback, or an eager-load constraint, as a read instead of business logic (#778)
- `logic-in-routes` grades local scopes named like collection methods, such as `Article::filter()`, as reads (#778)
- `logic-in-routes` grades reads on a route-bound model, `auth()->guard('api')->user()` or `Request::user()` as reads (#778)
- `logic-in-routes` grades a closure that only assigns plain values or reads and returns a read, directly or through `view()`, as that read (#778)
- `logic-in-routes` grades `cache()` and `session()` helper chains like their facade forms (#778)
- `logic-in-routes` no longer grades `whereIn()` on an in-memory collection as a database query (#778)
- `shield:baseline` creates a missing baseline directory, and reports a file it cannot write with an error and exit 1 instead of an uncaught `ErrorException` (#786)
- `logic-in-routes` grades a closure that is only a `DB::table()` read like the same read on a model, instead of High raw database queries (#788)
- `phpstan` and `collection-call-optimization` run PHPStan with `laravel/pao` disabled, so `shield:analyze` inside an AI coding agent no longer passes with no findings (#792)
- `phpstan` and `collection-call-optimization` report an error instead of passing when PHPStan prints JSON that is not its report (#792)
- `phpstan` and `collection-call-optimization` quote an error PHPStan reports outside any file as a 500-character excerpt when longer, instead of the whole text (#793)
- `phpstan` and `collection-call-optimization` keep `shieldci.excluded_paths` out of the PHPStan run unless the project config uses `excludes_analyse`, so an unparseable excluded file no longer stops it (#795)
- `phpstan` and `collection-call-optimization` leave Blade templates out of the PHPStan run, so a template PHPStan cannot parse no longer stops it (#795)
- `phpstan` no longer reports findings inside Blade templates, which PHPStan reads as plain PHP (#795)
- `phpstan` and `collection-call-optimization` return Skipped when every analysed path is excluded or holds only Blade templates, instead of analysing those files anyway (#795)

## v1.26.0

### Changed
- `csrf-protection` grades `$except` patterns matching every request, such as `**` and `*/*`, Critical instead of High, which changes their fingerprint (#666)
- `csrf-protection` reads an exclusion on a `routes/web.php` route variable after `withTrashed()` or a nullsafe call, which can fail a default `fail_on: high` build (#668)
- `csrf-protection` reports a route given `web` then excluded through its variable as excluded, not missing `web`, which changes its fingerprint (#668)
- `csrf-protection` reports each route on a registrar or router variable at its own line, which changes its fingerprint (#668)
- `login-throttling` no longer credits a throttle added through a route variable after an early `return`, which can fail a default `fail_on: high` build (#668)
- `login-throttling` reports a login route on a registrar after `apiSingleton()`, which can fail a default `fail_on: high` build (#668)
- `csrf-protection` checks Blade `<form>` tags spanning several lines and reads `@csrf` only inside the form, which can fail a default `fail_on: high` build (#676)
- `csrf-protection` reads an unquoted `method=post`, a `>` inside a quoted attribute or echo, and an upper-case `</FORM>`, which can fail a default `fail_on: high` build (#676)
- `csrf-protection` ignores `@csrf` inside a Blade or HTML comment, which can fail a default `fail_on: high` build (#676)
- `csrf-protection` reports a route file when any load of it leaves out `web`, which can fail a default `fail_on: high` build (#677)
- `csrf-protection` reports a route excluding the CSRF class its loading group applies, which can fail a default `fail_on: high` build (#677)
- `csrf-protection` reports removing, replacing or excluding an app CSRF subclass from the web group, which can fail a default `fail_on: high` build (#678)
- `csrf-protection` reports a redefined `bootstrap/app.php` web group with a `X::class.':params'` entry and no CSRF class, which can fail a default `fail_on: high` build (#678)
- `csrf-protection` names a credited subclass taken out of the `bootstrap/app.php` web group by its own name, which changes its fingerprint (#678)
- `csrf-protection` matches framework CSRF class names case-insensitively, which can fail a default `fail_on: high` build (#678)
- `authentication-authorization` lets a route action array's `middleware` replace the registrar's and reads its `excluded_middleware`, which can fail a default `fail_on: high` build (#680)
- `authentication-authorization` checks bare-method routes in `Route::controller()` groups, which can fail a default `fail_on: high` build (#680)
- `authentication-authorization` reads only the first `withoutMiddleware()` argument on a route or registrar, which can fail a default `fail_on: high` build (#696)
- `authentication-authorization` grades mutating `Route::match()` and `Route::any()` routes, which can fail a default `fail_on: high` build (#696)
- `authentication-authorization` treats excluding `Authenticate::class` as removing the `auth` alias, which can fail a default `fail_on: high` build (#696)
- `authentication-authorization` checks routes on a registrar a group callback captures with `use`, which can fail a default `fail_on: high` build (#696)
- `database-status` probes every read replica of a read/write-split connection, including one a `DB::extend()` resolver builds, which can fail a default `fail_on: high` build (#713)
- `directory-write-permissions` grades a missing or broken storage symlink Medium instead of Critical, so a fresh install warns rather than fails (#718)
- `dev-dependencies-production` scans the `config.vendor-dir` directory when composer lists no removals and `installed.json` is missing, which can fail a default `fail_on: high` build (#719)
- `eloquent-n-plus-one` reports a proven relation method call even when a column or accessor shares its name, which can fail a default `fail_on: high` build (#722)
- `eloquent-n-plus-one` grades a relation guessed from its name, or a chain of relations, Medium instead of High (#729)
- `eloquent-n-plus-one` grades findings Medium in a `Console/Commands` file that calls `chunk()`, `each()`, `lazy()` or eager-loads (#729)
- `eloquent-n-plus-one` checks views rendered from route closures, inline `view()` and `with()` bindings, and nested relation loops, which can fail a default `fail_on: high` build (#736)
- `eloquent-n-plus-one` reports relation reads and queries on an outer loop's variable inside an inner loop, which can fail a default `fail_on: high` build (#736)

### Fixed
- `csrf-protection` credits middleware added through a route variable, such as `$route->middleware('web')` in a custom route file (#668)
- `csrf-protection` no longer reports a resource narrowed to read actions with `->only()` on its variable (#668)
- `csrf-protection` reads action-array middleware on routes made on `Route::getFacadeRoot()` (#668)
- `login-throttling` credits `throttle` added through a route variable after `withTrashed()` or `where*()`, or inside a loop body (#668)
- `login-throttling` credits `throttle` on a registrar after `singleton()` (#668)
- `authentication-authorization` keeps a registrar variable's middleware when `whereNumber()`, a nullsafe `middleware()` or `singleton()` precedes `group()` (#668)
- `csrf-protection` no longer reports a commented-out form, an element such as `<formation>`, or a GET form with `data-method`, `formmethod` or `:method` (#676)
- `csrf-protection` credits an app subclass of the CSRF middleware and reads `Class::class.':params'` web group entries (#678)
- `csrf-protection` matches exclusions by exact name or subclass, as Laravel does, so a leading-backslash string no longer strips the class (#678)
- `csrf-protection` keeps a web group's known CSRF entries when an appended list cannot be read, and ignores exclusions with parameters such as `'X:strict'` (#678)
- `authentication-authorization` counts the `Authenticate` class, its app subclasses and custom groups holding auth as authentication (#680)
- `authentication-authorization` reads auth from route action arrays, `HasMiddleware` controllers and controller constructors (#680)
- `authentication-authorization` treats `guest:<guard>` like `guest` (#680)
- `authentication-authorization` reads only the first argument of a group's `withoutMiddleware()`, so a later `'auth'` no longer strips auth (#680)
- `authentication-authorization` applies the middleware every load of a route file gives it, such as a `then:` closure, to its routes (#693)
- `authentication-authorization` applies the prefix of a registrar a `then:` closure captures, so `public_routes` entries match (#693)
- `authentication-authorization` applies an auth group's middleware to a route file required inside its callback (#696)
- `authentication-authorization` credits a `can` group attribute or action key as authorization on Laravel 11+ (#696)
- `authentication-authorization` treats a route's `withoutMiddleware(Authenticate::class)` like `withoutMiddleware('auth')` (#696)
- `authentication-authorization` ignores `withoutMiddleware` text in comments when applying a route file's registration middleware (#696)
- `config-outside-config` no longer reports UUIDs or long snake_case and camelCase identifiers as API keys (#712)
- `config-outside-config` matches `excluded_domains` against a host with a trailing dot and skips `null` entries instead of erroring (#712)
- `config-outside-config` lets an `excluded_domains` entry such as `*.example.org` cover the bare domain (#712)
- `directory-write-permissions` reads an empty `filesystems.links` as no links instead of checking `public/storage` (#718)
- `dev-dependencies-production` reports only dev packages among the packages composer would remove (#719)
- `eloquent-n-plus-one` reads columns declared by `#[Fillable]`, `#[Appends]`, `casts()`, `$attributes` and `Attribute` accessors instead of reporting them as relations (#722)
- `eloquent-n-plus-one` matches accessors case-insensitively, so `getFirstNameAttribute()` read as `$item->firstname` is no longer reported (#722)
- `eloquent-n-plus-one` no longer treats a method with a built-in return type, such as `permalink(): string`, as a relation (#722)
- `eloquent-n-plus-one` knows the `activities` relation of Spatie's `LogsActivity` trait, so its models are read in full (#722)
- `eloquent-n-plus-one` reads `self::` and `static::` queries inside a model as that model, so undeclared names are no longer reported (#729)
- `eloquent-n-plus-one` no longer types static calls on facades and other non-model classes, such as `DB::table()->get()`, as models (#736)
- `eloquent-n-plus-one` honours `break N`, so a query followed by `break 1` or `break 2` out of every loop is no longer reported (#736)
- `eloquent-n-plus-one` no longer reports relation property writes or relations eager-loaded through `withWhereHas()`, `load()` or a nested `with()` closure (#736)
- `shield:analyze` restores the caller's time limit afterwards, so an in-process call no longer leaves its timeout on a queue worker (#739)

## v1.25.0

### Changed
- `up-to-date-migrations` reads migration state from the migrator, so Laravel 9 releases without `migrate:status --pending` report pending migrations instead of an error (#641)
- `up-to-date-migrations` checks the table named in `database.migrations`, so a missing renamed table is reported, which can fail a default `fail_on: high` build (#641)
- `unused-global-middleware` warns instead of passing when the container cannot build `TrustProxies` (#644)
- `cache-driver` grades `failover`, `storage` and `session` stores instead of reporting them as unsupported, which can fail a default `fail_on: high` build (#652)
- `cache-driver` reports a null default store in production or staging as caching disabled, which can fail a default `fail_on: high` build (#652)
- `cache-driver` no longer runs in CI mode, since the CI environment says nothing about the production cache (#652)
- `cache-prefix-configuration` grades `database` stores Low and Redis, Memcached or DynamoDB stores Medium, so stock Laravel 11+ no longer fails a default `fail_on: high` build (#654)
- `cache-prefix-configuration` counts the Redis and Memcached client prefix, which changes the fingerprint of Redis findings (#654)
- `cache-prefix-configuration` treats a store's empty `prefix` as set instead of falling back to `cache.prefix`, as Laravel does (#654)
- `cache-prefix-configuration` checks the shared stores behind a `failover` default store instead of skipping it (#654)
- `collection-call-optimization` reports findings the project's PHPStan config narrows or ignores, instead of passing (#655)
- `collection-call-optimization` grades findings Medium instead of High, so they no longer fail a default `fail_on: high` build (#655)

### Fixed
- `up-to-date-migrations` no longer reports a renamed migrations table as missing (#641)
- `unused-global-middleware` no longer flags `TrustHosts`, which validates the Host header without `TrustProxies` (#644)
- `unused-global-middleware` reads the proxies a `TrustProxies` subclass returns from `proxies()`, instead of telling users to delete it (#644)
- `shield:analyze --format=json`, `--report` and `shield:baseline` substitute invalid UTF-8 instead of writing an empty report or baseline or dropping the upload (#646)
- `phpstan` includes the project config under every name PHPStan discovers, such as `phpstan.dist.neon`, so errors the project ignores are no longer reported (#660)
- `phpstan` and `collection-call-optimization` leave out findings in files matched by `shieldci.excluded_paths`, such as `app/Legacy/*` (#661)
- `collection-call-optimization` leaves `resources/views` out of its PHPStan run, so a Blade template that does not parse no longer errors the run (#663)

## v1.24.0

### Changed
- `login-throttling` reads login routes written over several lines, with `Route::match()`, named arguments, an aliased facade or a router variable, which can fail a default `fail_on: high` build (#615)
- `csrf-protection` reports a route held in a variable whose CSRF middleware a later `withoutMiddleware()` removes, which can fail a default `fail_on: high` build (#615)
- `framework-override` analyzes a project checked out under a directory named `tests`, such as `/builds/tests/app`, instead of skipping every file, which can fail a default `fail_on: high` build (#624)
- `authentication-authorization` checks routes on a registrar chain, a router or registrar variable, an arrow-function group, or assigned to a variable, which can fail a default `fail_on: high` build (#626)
- `authentication-authorization` applies a group's `withoutMiddleware('auth')` or `excluded_middleware` to routes at any depth, which can fail a default `fail_on: high` build (#626)
- `authentication-authorization` exempts a route only when every URL its route file is served at matches `public_routes`, which can fail a default `fail_on: high` build (#626)
- `authentication-authorization` reports a FormRequest with no `authorize()` method at High when an unprotected sensitive action uses it, which can fail a default `fail_on: high` build (#626)
- `queue-timeout-configuration` treats a missing `retry_after` as Laravel's 60 seconds instead of 90, which can fail a default `fail_on: high` build (#628)
- `queue-timeout-configuration` grades each connection against every Horizon supervisor on it, merged with `defaults` as Horizon does, which can fail a default `fail_on: high` build (#628)
- `queue-timeout-configuration` reads `connection_timeouts` by queue connection name, which can fail a default `fail_on: high` build (#628)
- `frontend-vulnerable-dependencies` warns instead of passing when `npm audit` or `yarn audit` did not run or the lock file misses a declared dependency (#631)
- `frontend-vulnerable-dependencies` grades `info` advisories as Low and advisories with no severity as High, instead of Critical (#631)
- `queue-timeout-configuration` no longer reads a connection's `timeout` key as the worker timeout, since no queue worker reads it, which can fail a default `fail_on: high` build (#635)
- `queue-timeout-configuration` fails a Horizon supervisor whose `timeout` is 0, negative or empty, since its jobs never time out, which can fail a default `fail_on: high` build (#635)

### Fixed
- `authentication-authorization` reads a route file's prefix from more registration forms, such as a `then:` callback in a variable or a provider in `app/Providers/`, so listed `public_routes` match (#613)
- `authentication-authorization` no longer reports `Auth::user()` without a null check in a method reached only by routes carrying `auth` (#613)
- `csrf-protection` and `authentication-authorization` credit middleware set on a registrar derived from a router variable (#615)
- `login-throttling` no longer reads route text inside a string or heredoc as a login route (#615)
- `login-throttling` credits a throttled login route written over several lines to its controller, instead of reporting the controller method as lacking rate limiting (#615)
- `framework-override` no longer reports the Laravel 9 and 10 HTTP and Console Kernels as extending core framework classes (#624)

## v1.23.0

### Changed
- `login-throttling` grades an api file passed to `group()` through a path variable by the API rules, which can fail a default `fail_on: high` build (#578)
- `config-outside-config` scans projects checked out under a `tests/`, `config/`, `vendor/`, `database/seeders/` or `database/factories/` directory instead of skipping them, which can fail a default `fail_on: high` build (#582)
- `autoloader-optimization` reports an unoptimized Composer autoloader at High, which can fail a default `fail_on: high` build (#584)
- `config-outside-config` reports loopback and private-IP URLs written with userinfo, such as `http://user@127.0.0.1` (#585)
- `csrf-protection`, `login-throttling` and `authentication-authorization` apply only the last `middleware()` call before `group()`, which can fail a default `fail_on: high` build (#588)
- `login-throttling` applies only the last `middleware()` call a `Route::middleware()` chain makes before a verb such as `post()`, which can fail a default `fail_on: high` build (#588)
- `login-throttling` stops crediting a throttle removed by `api(remove:)` or `removeFromGroup()`, which can fail a default `fail_on: high` build (#595)
- `login-throttling` reads only the leading array of `->middleware(['auth'], 'throttle:5,1')`, as Laravel does, which can fail a default `fail_on: high` build (#595)
- `login-throttling` no longer gives the web group's throttle to a route file registered by a group that does not name `web`, such as `Route::prefix('hooks')->group(...)`, which can fail a default `fail_on: high` build (#595)
- `login-throttling` drops a parameterless `ThrottleRequestsWithRedis` when a route excludes `ThrottleRequests`, as Laravel does, which can fail a default `fail_on: high` build (#595)
- `login-throttling` applies a route's and its groups' middleware exclusions to the throttle its controller registers, which can fail a default `fail_on: high` build (#595)
- `login-throttling` grades `routes/api.php` by the API rules when it is registered through positional `withRouting()` arguments, `withRouting(api: $file)` or a provider path method, which can fail a default `fail_on: high` build (#595)
- `csrf-protection`, `login-throttling` and `authentication-authorization` read `->attribute('withoutMiddleware', ...)` as a `withoutMiddleware()` call and report the routes it uncovers, which can fail a default `fail_on: high` build (#599)
- `csrf-protection` reports Laravel 13 routes excluding the `ValidateCsrfToken` a Kernel web group lists, which can fail a default `fail_on: high` build (#602)
- `csrf-protection` reports a route whose action array removes `web` or the CSRF middleware through `excluded_middleware`, as it does `withoutMiddleware()`, which can fail a default `fail_on: high` build (#609)
- `csrf-protection` reports `Route::middleware('web')->post('/x', ['middleware' => 'auth', ...])`, since the action array's middleware replaces the registrar's as it does in Laravel, which can fail a default `fail_on: high` build (#609)
- `csrf-protection` drops the extra keys of a controller callable such as `[InvoiceController::class, 'store', 'middleware' => 'web']` and the middleware its registrar set, as Laravel does, which can fail a default `fail_on: high` build (#609)

### Fixed
- `csrf-protection` reads route files passed to `group()` through a path variable instead of reporting their POST routes (#578)
- `config-outside-config` no longer reports prefixed snake_case identifiers, such as `api_response_cache_key`, as API keys (#582)
- `config-outside-config` no longer reports public hosts that start with `localhost` or a private IP, such as `localhost.run` (#585)
- `login-throttling` compares a class string with a leading backslash as written, so `withoutMiddleware('\Illuminate\Routing\Middleware\ThrottleRequests:5,1')` no longer removes `throttle:5,1` (#595)
- `csrf-protection`, `login-throttling` and `authentication-authorization` apply the middleware a route registrar held in a variable carries (#595, #599)
- `authentication-authorization` recognises groups on a router variable, `app('router')` or a group callback's router parameter, and `group` in any case, instead of reporting the routes they protect (#599)
- `csrf-protection` no longer reports Laravel 11/12 routes excluding `ValidateCsrfToken` when the Kernel web group runs `VerifyCsrfToken` (#602)
- `csrf-protection` no longer reports a route excluding a CSRF class when the Kernel's global `$middleware` runs CSRF, since `withoutMiddleware()` only filters route middleware (#602)
- `csrf-protection` no longer reports a route excluding a CSRF class the web group lists with parameters, such as `csrf:strict`, unless the exclusion names the same `Class:params` string (#602)
- `csrf-protection` no longer assumes a `bootstrap/app.php` web-group class without a parent extends `VerifyCsrfToken`, so excluding the framework `VerifyCsrfToken` is no longer reported (#602)
- `csrf-protection` reads the `middleware` key of a route's action array, such as `['middleware' => 'web', 'uses' => ...]`, instead of reporting `no "web" middleware detected` (#609)
- `csrf-protection` reads the methods a `Route::match()` call names through a `methods:` argument, so a GET-only route is no longer reported (#609)

## v1.22.0

### Changed
- `csrf-protection` reports `preventRequestForgery(except: ['*'])` on Laravel 13 at Critical instead of passing it, which can fail a default `fail_on: high` build (#539)
- `csrf-protection` reports `web(remove: [PreventRequestForgery::class])` on Laravel 13 at Critical instead of passing it, which can fail a default `fail_on: high` build (#539)
- `csrf-protection` reports a `group('web', ...)`, `replace` or `removeFromGroup()` call that drops the CSRF middleware from the web group, which can fail a default `fail_on: high` build (#539)
- `csrf-protection` reads `except:` lists and the `$except` property through the AST, so a `'*'` entry in any position is reported at Critical and can fail a default `fail_on: high` build (#544)
- `csrf-protection` keeps judging the web group after a `group('web', ...)` call it cannot read, so a later CSRF removal is reported, which can fail a default `fail_on: high` build (#544)
- `csrf-protection` reports a web-group replacement for the CSRF middleware that it cannot read at Medium, instead of passing it, since the replacement may not extend the CSRF middleware (#544)
- `csrf-protection` no longer lets a route borrow `->middleware('web')` from the next statement, or a one-line web group cover the rest of the file, which can fail a default `fail_on: high` build (#547)
- `csrf-protection` checks write routes registered through `Route::any()`, `Route::match()`, `Route::resource()` or `$router->post()`, which can fail a default `fail_on: high` build (#547)
- `csrf-protection` reports a route in a custom route file whose CSRF middleware is removed through `withoutMiddleware()` or `excluded_middleware`, which can fail a default `fail_on: high` build (#547)
- `csrf-protection` reports a route that strips CSRF through `withoutMiddleware()` or `excluded_middleware` in `routes/web.php` or a file `web` covers, which can fail a default `fail_on: high` build (#556)
- `csrf-protection` checks `apiResource()`, `singleton()` and the other resource forms like `resource()`, which can fail a default `fail_on: high` build (#556)
- `csrf-protection` checks routes registered on `$this->router`, `app('router')`, a parameter typed `Router` or a group callback's parameter, which can fail a default `fail_on: high` build (#556)
- `csrf-protection` reports `Route::middleware('web')->middleware('auth')->post(...)`, since the later `middleware()` call replaces `web` as it does in Laravel, which can fail a default `fail_on: high` build (#556)
- `csrf-protection` moves some routes between its `no "web" middleware detected` and CSRF-excluded messages, so their baseline entries stop matching (#556)
- `login-throttling` grades a route file registered through `Route::group(['middleware' => 'api'], ...)` by the API rules, which can fail a default `fail_on: high` build (#549)
- `login-throttling` grades every file in a `group([...])` list registered under `api` by the API rules, which can fail a default `fail_on: high` build (#555)
- `login-throttling` grades files an api route file loads through `require` or `group()`, and files required inside an api group, by the API rules, which can fail a default `fail_on: high` build (#560)
- `login-throttling` reports a login route in such a file as `API authentication route` instead of `Login route`, so its baseline entry stops matching (#549)
- `login-throttling` reports a login route whose throttle is removed through `withoutMiddleware()` or `excluded_middleware`, which can fail a default `fail_on: high` build (#560)
- `login-throttling` covers a login route only when every prefix and domain its route file is registered under is throttled, which can fail a default `fail_on: high` build (#560)
- `login-throttling` no longer counts a computed middleware name such as `'throttle'.config(...)` on a route file registration, which can fail a default `fail_on: high` build (#560)
- `login-throttling` counts a `group()` call as a route group only when it is made on the router, which can fail a default `fail_on: high` build (#560)
- `BootstrapRouteParser::getGroupRegisteredRouteFiles()` returns each registration's group calls as a `calls` list instead of a single `call`, so code reading `call` breaks; the method is now `@internal` (#560, #575)
- `csrf-protection` reports a Kernel that names CSRF only in `$middlewarePriority` or a `use` import as not registering it, which can fail a default `fail_on: high` build (#568)
- `authentication-authorization` applies a group's prefix to every file in a `->group([...])` list, so a `public_routes` pattern written without that prefix may stop matching (#571)
- `authentication-authorization` applies the prefix a `withRouting(then:)` callback registers a route file under, so `public_routes` patterns written for that prefix match and ones written for `/api/...` may stop matching (#571)

### Fixed
- `csrf-protection` accepts Laravel 13's `PreventRequestForgery` and `preventRequestForgery()`, instead of reporting a Kernel that registers it as missing CSRF (#539)
- `csrf-protection` no longer reports `use()` or `remove()`, which edit the global stack rather than the web group (#539)
- `csrf-protection` no longer reports removing or replacing the other Laravel version's CSRF class name, which leaves the web group unchanged (#544)
- `csrf-protection` reads a Kernel comment as commented-out CSRF middleware only when the comment is itself a middleware entry (#544)
- `csrf-protection` ignores commented-out entries in the CSRF middleware's `$except` property, instead of reading them as live exclusions (#544)
- `csrf-protection` reads custom route files through the AST, so `web` counts at any position in a route's or group's middleware (#547)
- `csrf-protection` recognises `Route::middleware('web')->group(...)` in a custom route file, instead of reporting its routes (#547)
- `csrf-protection` keeps a web group open past the closing `});` of a nested non-web group, instead of reporting the routes after it (#547)
- `csrf-protection` counts the CSRF middleware applied directly to a route or group, such as `->middleware(VerifyCsrfToken::class)`, as protection (#547)
- `csrf-protection` covers files a custom route file requires inside a web group, at any depth, instead of reporting their routes (#547)
- `csrf-protection` and `login-throttling` recognise a route file registered through `->Middleware(...)` in any letter case, such as `Route::Middleware('web')->group(...)` (#547)
- `csrf-protection` treats a route file registered through `Route::group(['middleware' => 'web'], ...)` as covered, and one registered under `api` as skipped, instead of reporting their POST routes (#549)
- `login-throttling` keeps the framework's throttle verdict when `throttle` is re-registered to a class it cannot read, such as a package middleware (#552)
- `csrf-protection` no longer reports a commented-out Kernel CSRF entry when the `web` group or global stack runs CSRF on an active line (#553)
- `csrf-protection` and `login-throttling` read every file in a `->group([...])` list, instead of only a single path or closure (#555)
- `csrf-protection` no longer reports excluding `VerifyCsrfToken` on Laravel 13, where the web group still runs `PreventRequestForgery` (#556)
- `csrf-protection` no longer reports routes in files that `routes/api.php` loads, such as a versioned API layout (#556)
- `csrf-protection` and `login-throttling` resolve `require base_path(...)` inside a route group, so the required file inherits its registration (#560)
- `csrf-protection` no longer reports routes an `api` group reaches inside a custom route file, or a file loaded only inside such a group, as missing `web` middleware (#576)

## v1.21.0

### Added
- `MiddlewareThrottleDetector` reports whether named middleware groups in the Kernel or `bootstrap/app.php` are throttled (#520)
- `BootstrapRouteParser` takes an optional judge, so an app alias for `ThrottleRequests` counts as a throttle (#530)

### Changed
- `app-key-security` explains how to rewrite an `export` or quoted `APP_KEY` line that `php artisan key:generate` cannot replace (#524)

### Fixed
- `debug-mode` reads `app.debug` from the returned config array, so a commented-out or nested `debug` entry is no longer reported (#509)
- `app-key-security` reads `key` and `cipher` from the returned config array, so commented-out or nested entries are no longer reported (#511)
- `app-key-security` accepts the `AES-128-GCM` and `AES-256-GCM` ciphers, instead of reporting them at High (#513)
- `app-key-security` reports an `APP_KEY` whose size does not match the configured cipher, which Laravel's encrypter rejects (#516)
- `app-key-security` checks each `APP_PREVIOUS_KEYS` entry against the cipher on Laravel 11+, where a wrong-size entry fails any request that uses the encrypter (#519)
- `login-throttling` recognises group throttles set with `ThrottleRequests::using()`, an aliased import or a chained configurator call (#520)
- `app-key-security` reads the `APP_KEY` name as dotenv does, so `export APP_KEY=` and quoted names are found and `app_key` is not (#524)
- `app-key-security` validates the last of several `APP_KEY` lines, the one Laravel reads, rather than the first (#524)
- `login-throttling` matches group throttle middleware by name rather than substring, so `skip-throttle` no longer counts as a throttle (#526)
- `login-throttling` no longer reports a login controller whose route group throttles with a class form, such as `ThrottleRequests::class` (#530)
- `env-variables-complete` no longer reports `export`, quoted or lowercase `.env` names that Laravel loads as missing (#531)
- `env-example-documented` reports a lowercase `.env` name such as `app_name` as undocumented, since dotenv loads it as a separate variable (#531)
- `env-example-documented` counts `export` and quoted names in `.env.example` as documented, and skips the inner lines of multi-line values (#531)
- `login-throttling` no longer credits throttle text near a route, so `->middleware('throttles.audit')` no longer clears a login route (#533)
- `login-throttling` credits a throttle passed after another middleware, such as `->middleware('auth', 'throttle:6,1')` (#533)
- `env-variables-complete` reads `.env` values as dotenv does, so `report_redundant` reports `CACHE_TTL=60 # seconds` restating a default (#535)
- `csrf-protection` treats a route file registered with `->middleware('auth', 'web')` as web, instead of reporting its POST routes (#536)
- `login-throttling` judges a route file registered with `->middleware('auth', 'api')` against the api group throttle, not the web group's (#536)

## v1.20.0

### Added
- `OriginReachabilityChecker::probeFollowingSameHost()` follows same-host redirects and returns a new `RedirectChain` (#499)

### Changed
- `phpstan` explains an unsupported level, such as 10 on PHPStan 1, before starting PHPStan (#504)

### Fixed
- `missing-error-tracking` reads Nightwatch's flags from the process environment, not only `.env` (#498)
- `xss-vulnerabilities` no longer grades the CSP of an off-host redirect, such as a Cloudflare Access login page (#499)
- `xss-vulnerabilities` warns when its CSP check cannot reach the origin, instead of passing (#499)
- `phpstan` passes `'max'` through to PHPStan, instead of running at level 5 (#504)
- `debug-mode` no longer reports `print_r()` or `var_export()` returning their output, unless it is printed (#505)
- `debug-mode` no longer reports `debug_backtrace()`, which never prints (#505)
- `config-outside-config` counts an environment marker only in a subdomain, so `dev.to` is no longer reported (#506)
- `config-outside-config` reports hosts on the reserved `.test`, `.localhost` and `.local` TLDs (#506)

## v1.19.0

### Added
- `DetectsErrorTracking` shares the error-tracking package list, now including Flare, Inspector and Nightwatch (#494)

### Fixed
- `missing-error-tracking` no longer passes on a tracker installed only under `require-dev` (#494)
- `asset-cache-headers` warns about an asset it could not fetch, instead of failing at High (#495)
- `asset-cache-headers` probes assets under `app.asset_url` or `app.mix_url` rather than `app.url` (#495)

## v1.18.0

### Added
- `OriginReachabilityChecker` takes an optional `ProbeRequest`, so a probe can send `Accept-Encoding` and keep the origin's `Content-Encoding` (#488)

### Changed
- `login-throttling` reports each unthrottled login route in `routes/auth.php`, replacing the single file-level Breeze or Jetstream finding (#483, #491)

### Fixed
- `login-throttling` ignores commented-out code, so a commented-out route or throttle no longer changes the result (#482)
- `login-throttling` scans `routes/web.php`, which every install registers in the `web` group, so an unthrottled `POST /login` is reported (#483)
- `login-throttling` no longer lets an api-group throttle, such as the stock `throttle:api`, clear web login routes or skip the Fortify check (#483)
- `login-throttling` no longer reports a login controller whose route carries throttle middleware or whose FormRequest throttles, such as `$request->authenticate()` (#484, #486)
- `login-throttling` reads a route's throttle to the end of its statement, so a one-line route no longer borrows the next route's throttle (#490)
- `login-throttling` credits a login route only with its own controller's or middleware's throttling, so a throttled web controller no longer hides an unthrottled API route (#491)
- `login-throttling` detects a login route chained after another call, such as `Route::middleware('guest')->post()` (#491)
- `login-throttling` no longer reports Fortify without a `limiters` config or after `Fortify::ignoreRoutes()`, since neither leaves an unthrottled Fortify login route (#491)
- `login-throttling` checks Fortify even when the app calls `RateLimiter` itself, and reports a login pipeline that leaves out `EnsureLoginIsNotThrottled` (#491)

## v1.17.0

### Added
- The report lists files the parser could not read under `parse_failures`, and the console warns that a pass does not cover them (#457)
- The report includes `parser_compatibility`, and the console warns when the installed php-parser is older than the running PHP (#457)
- `phpstan` reports declarations PHP refuses to compile, such as a colliding import, under a new Critical `compile-errors` category (#474)
- `phpstan` reports every used void result under a new High `used-void-result` category, rather than as Critical or High by call type (#479)

### Changed
- Requires `shieldci/analyzers-core ^2.8` (was `^2.6`), for parse-failure reporting (#457)
- `chunk-missing` no longer exempts a fetch because its select uses `DB::raw()` (#458)
- `service-container-resolution` names an enum it reports, such as `App\Enums\Status::label`, rather than `Unknown::label` (#454)
- `service-container-resolution` names an anonymous class such as `LabelService@anonymous::label`, rather than a non-existent `App\Services\Anonymous::label` (#454)
- `missing-database-transactions` names an anonymous class after its resolved parent, such as `App\Support\Handler@anonymous` (#470)
- `phpstan` reports compile errors and used void results as `Compile Errors detected` and `Used Void Results detected`, so a baselined row is reported once more (#474, #479)

### Fixed
- `chunk-missing` no longer flags a fetch bounded by a key list, such as `whereIn('id', $ids)`, unless the list is a subquery (#458, #471)
- `chunk-missing` no longer flags a fetch grouped only by columns its `whereIn()` or `where()` filters pin, since it returns one row per combination (#458)
- `chunk-missing` reports a loop over a fetch captured by a closure's `use` (#454)
- `missing-database-transactions` tells apart same-named methods of different classes in one file (#466)
- `missing-database-transactions` no longer treats a helper as protected when only a class declared inside `DB::transaction()` calls it (#454)
- `mixed-query-builder-eloquent` no longer drops a file with two imports on one alias and reports a pass (#452)
- `mixed-query-builder-eloquent` counts connection-qualified writes and further write methods, such as `updateFrom()`, against its `withoutGlobalScope()` exemption (#460)
- `mixed-query-builder-eloquent` keeps a table reported as mixed after a later query-builder read (#464)
- `authentication-authorization` no longer errors on a file with two imports on one alias (#463)
- `service-container-resolution` and `missing-docblock` no longer error on a file with two imports on one alias (#473)
- `framework-override`, `fat-model` and `logic-in-routes` no longer skip a file with two imports on one alias (#473)
- `eloquent-n-plus-one` recognises a model referenced in a different case, such as `product::get()` (#465)
- `eloquent-n-plus-one` flags a relationship registered through `parent::resolveRelationUsing()` (#468)
- `fillable-foreign-key` and `mass-assignment-vulnerabilities` recognise a model whose parent is a relative name, such as `Catalog\Record` (#467)
- `phpstan` fails the build and lists the files under `stopped_at` when PHPStan stops at a file it cannot parse or reflect, instead of warning (#474, #478)
- `collection-call-optimization` returns an error instead of a pass when PHPStan stops at a file (#474)

## v1.16.1

### Changed
- Issue messages name an anonymous class the way PHP does, such as `Migration@anonymous`, rather than `Unknown` (#435)

### Fixed
- `missing-database-transactions` recognises `DB::connection(...)->transaction()` and a fully qualified or aliased `DB::transaction()` (#421, #446)
- `missing-database-transactions` no longer counts a cache, filesystem or queue client call as a database write, including one declared on a parent or trait (#421, #427, #441)
- `chunk-missing` no longer reports a facade read such as `Cache::get()` as an unchunked query (#421)
- `eloquent-n-plus-one`, `chunk-missing` and `missing-database-transactions` no longer exempt an app model named like a facade, such as `App\Models\Event` (#424, #428, #436, #446)
- `missing-database-transactions`, `missing-docblock`, `service-container-resolution`, `mixed-query-builder-eloquent` and `chunk-missing` analyze a method correctly when it declares a nested class (#435)
- `eloquent-n-plus-one` inherits a parent model's relationships when `extends` uses different case or a relative name (#448)
- `mixed-query-builder-eloquent` tracks a model assigned through an imported name, such as `$query = User::query()` (#439)

## v1.16.0

### Added
- `OriginReachabilityChecker` probes each origin the app declares once and names the outcome, so an unreachable host cannot read as a clean result (#404)

### Changed
- `env-http-accessibility` verifies TLS certificates on its probes, so a staging origin with a self-signed certificate warns rather than passing (#408)
- Requires `shieldci/analyzers-core ^2.6` (was `^2.5`), for the shared AST parser every analyzer now resolves through (#412)

### Fixed
- `logic-in-blade` and `eloquent-n-plus-one` analyze Blade views containing a multi-line directive, an inline `@php`, a `@switch` or a raw `<?php` tag, rather than skipping them and reporting a pass (#407, #409, #413, #414, #416)
- `logic-in-blade` no longer reports `blade-unclosed-php-block` for a `@php` that is not a directive, such as one written in prose or inside `{{-- --}}` (#414)
- `logic-in-blade` no longer reports `blade-inline-php` for a `<?php` occurring inside a `@php` block body, such as one in a string or heredoc (#416)
- `env-http-accessibility` warns when a location produced no response, instead of reporting the web server properly configured from zero replies (#408)

## v1.15.3

### Changed
- Requires `shieldci/analyzers-core ^2.5` (was `^2.3`), so a failed analyzer's stack trace no longer records each frame's arguments (#398)

### Fixed
- `method-length` no longer loses a method's declarative exemption to a leading assignment or a trailing comment (#394)
- `method-length` exempts up to 15 declarative statements rather than 5, so six `RateLimiter::for()` blocks are no longer flagged (#394)
- An analyzer that catches its own failure truncates and redacts the message, so `database-status` no longer reports a raw PDO error (#401)

## v1.15.2

### Fixed
- `phpstan` and `collection-call-optimization` run on projects that require a newer PHP than the `php` first on `PATH`, instead of aborting with "PHPStan produced no analysable output" (#390)

## v1.15.1

### Fixed
- `logic-in-blade`, `csrf-protection` and `xss-vulnerabilities` honour `excluded_paths` when scanning Blade views and JavaScript files (#385)
- `unused-global-middleware` and `cookie` name the middleware file the project actually has, `app/Http/Kernel.php` or `bootstrap/app.php`, instead of choosing by Laravel version or naming a file that is not there (#387)
- `phpstan` and `collection-call-optimization` run on projects whose `phpstan.neon` or `phpstan/extension-installer` already loads Larastan, instead of aborting with "This file is included multiple times" (#388)

## v1.15.0

### Added
- `report.snippet_plain_mode` and `report.snippet_syntax_highlighting` now govern a real code preview rendered under each console finding (#380)

### Changed
- `fat-model`, `nesting-depth`, `method-length`, `helper-function-abuse` and `env-example-documented` warn instead of failing a default `fail_on: high` build, and `authentication-authorization` reports an unprotected route as Critical, after every analyzer's severity metadata was audited against the findings it emits (#347)
- `php-side-filtering` reports High rather than Critical, since Critical is reserved for security exposure, data loss, or an app that cannot serve requests (#349)
- `shield:analyze` exits 1 when an analyzer could not complete; add the analyzer id to `dont_report` in `config/shieldci.php` to waive one (#351)
- Requires `guzzlehttp/guzzle ^7.0|^8.0` (was `^7.0`), so installing on a Laravel 13 app no longer fails or downgrades the app's guzzle (#359)
- A malformed config value is now a suppressible finding rather than an analysis error, and a missing prerequisite reports skipped, across `cache-driver`, `queue-driver`, `session-driver`, `mysql-single-server-optimization`, `view-caching`, `config-caching`, `collection-call-optimization` and `phpstan` (#362)
- Requires `shieldci/analyzers-core ^2.3` (was `^2.1`) for the config-location helpers the unpublished-config fixes now resolve through (#373)

### Fixed
- `logic-in-blade` flags `file_get_contents()` as an API call only when the argument spells out a remote target, so `{!! file_get_contents(public_path('img/logo.svg')) !!}` is no longer reported (#341)
- `phpstan` reports an error instead of a clean pass when a run does not finish, such as an internal error or a configured path that does not exist (#342)
- `collection-call-optimization` works in an installed package at all: its shipped config included Larastan by a path resolving inside `vendor/shieldci/laravel/vendor`, so PHPStan aborted and the analyzer reported a pass on every real install (#345)
- `phpstan` no longer reports the Larastan 2.9.0 env-call finding twice, once under Other PHPStan Issues and once through `env-call-outside-config` (#350)
- `phpstan` no longer reads the unmatched ignore patterns in a project's own `phpstan.neon` as an analysis that did not complete (#354)
- `cache-driver` assesses the driver when `config/cache.php` has not been published, instead of erroring out on a stock Laravel 11+ skeleton (#356)
- Eight analyzers omit the issue location when the config file they report on is not published, rather than pointing into a file merged from the framework or fabricating line 1 (#361)
- The exit-code gate now sees a failure that names no issue, waives `dont_report` analyzers under `fail_threshold`, and falls back to the documented default on an unrecognised `fail_on` (#363)
- `shield:baseline` no longer waives an analyzer that could not run by writing it into the baseline's `dont_report`, and names the analyzers the baseline does not cover (#365)
- A failed analyzer's exception class and stack trace survive into the JSON report, and `timeToFix` reaches `--format=json` (#366)
- `shieldci.report.format` and `SHIELDCI_REPORT_FORMAT` take effect: `--format` declared a default of its own, so the config fallback behind it was unreachable (#370)
- `shield:analyze` writes no ANSI escapes to a piped or redirected run, and honours `--no-ansi`, `NO_COLOR` and `FORCE_COLOR` throughout rather than for a handful of messages (#372)
- `shield:analyze --format=json` keeps advisories such as a baseline notice or an unmapped `APP_ENV` on stderr, so the report on stdout stays parseable (#374)
- `--output` writes to the path it validated, resolved against `base_path()`, and always as JSON rather than console art (#379)
- An empty or missing `shieldci.paths.analyze` falls back to the shipped paths, instead of leaving 108 file analyzers scanning nothing and reporting a pass (#382)

## v1.14.0

### Added
- `EloquentModelDetector`: `verdictForClassName()`/`isModelClassName()` resolve a class reference through the referencing file's imports (#326)
- `eloquent-n-plus-one` answers conclusively once a model's whole chain is read, so plain columns like `sku` are no longer flagged (#334)

### Fixed
- `logic-in-blade` exempts paginator window views, wherever they live, from the move-to-controller checks (#327)
- `logic-in-blade` nested-`@foreach` now matches a linear search on the inner loop's key, not only its value (#329)
- `eloquent-n-plus-one` treats snake_case property access as a column, so `*_type` columns are no longer flagged (#331)
- `eloquent-n-plus-one` resolves relationships from traits and parents, so `$user->notifications` on `Notifiable` is no longer flagged (#333)
- `phpstan` gives each error one category, ending duplicate findings and inflated counts; unmatched errors go to a new `other` category (#337)
- `service-container-resolution` handles php-parser 5.9's `ArgPlaceholder`, restoring container-call detection (#338)

## v1.13.3

### Fixed
- `xss-vulnerabilities` no longer flags a single-line `<script>` tag's own HTML attributes (such as a CSP nonce) as JavaScript-context injection (#324)

## v1.13.2

### Fixed
- `env-example-documented` no longer flags bare `env()` keys read in vendor-named config files such as `services.php` (#322)

## v1.13.1

### Fixed
- `env-example-documented` now requires a `.env.example` entry only for config `env()` keys without a default (#320)

## v1.13.0

### Added
- `env-example-documented` now also reports an `env()` key read by the app's own `config/` files but absent from `.env.example`, per key at the config file and line; keys shipped by installed packages' vendor configs and stock Laravel skeleton keys are exempt, and an `ignored_keys` option (wildcards allowed) covers the rest (#318)
- `env-variables-complete` gains opt-in `report_defaulted` and `report_redundant` options (default off) that report config-defaulted absences and `.env` values restating a config default as Info issues (#317)

### Fixed
- `env-variables-complete` no longer flags a variable missing from `.env` when its `env()` call in `config/` supplies a real default, so a lean `.env` holding only overrides and secrets passes; a bare `env('KEY')` or explicit `null` default still reports High (#317)

## v1.12.6

### Fixed
- `public_routes` now composes route-group prefixes into the full URI before matching the allowlist, so a prefixed nested route is no longer flagged as unprotected (#305)
- `authentication-authorization` now resolves string middleware aliases (e.g. `['device.token']`) to their class via an alias map from `bootstrap/app.php` and `app/Http/Kernel.php`, so a route guarded by a custom alias is no longer flagged as missing authentication; `auth.basic` is recognised too (#312)
- `vulnerable-dependencies` now hydrates each OSV advisory (`GET /v1/vulns/{id}`) for its real title, CVE, and affected ranges, matches comma-separated ranges as AND, and fails open when a range can't be resolved (#313)
- `login-throttling` no longer flags Sanctum-style APIs: it recognises `$middleware->throttleApi()` as global throttling, detects fluent/array throttled route groups via AST line ranges, and skips non-credential endpoints like `auth/logout`, `auth/me`, and `auth/signout` (#314)
- `service-container-resolution` no longer flags container access inside `addGlobalScope()`, `addGlobalScopes()`, or `resolveRelationUsing()` closures, which Eloquent invokes in a DI-impossible context like the already-exempt model-event closures; service bindings stay flagged (#315)

## v1.12.5

### Changed
- `shieldci.memory_limit` acts as a floor, so it no longer lowers a higher ambient limit such as Vapor's runtime default or an unlimited CLI (#302)

### Fixed
- `shield:analyze` no longer exhausts the PHP memory limit on a multi-megabyte codebase, where an analyzer type-hinting the concrete parser received a private instance whose cache was never cleared between analyzers (#302)
- Analyzers that built a parser per file, as `xss-vulnerabilities` did, reuse the shared one, removing redundant re-parsing and unmanaged caches (#303)

## v1.12.4

### Fixed
- `eloquent-n-plus-one` no longer flags a loop-dependent query whose chain takes a pessimistic row lock, such as `StoreItem::lockForUpdate()->whereKey($id)->firstOrFail()` inside a `foreach` (#297)
- `eloquent-n-plus-one` no longer flags a loop-dependent query followed by an unconditional `return` or `throw`, or a `break` when a single loop encloses it, since it runs at most once per call (#298)
- `mass-assignment-vulnerabilities` no longer flags an `update()`, `create()` or `fill()` argument that is an array literal whose keys are all string literals, such as `$entry->update(['days' => $collection->all()])` (#299)
- `php-side-filtering` no longer flags an argument-less `filter()` or `reject()` after an Eloquent fetch, which has no predicate to push into a `WHERE` clause (#300)

## v1.12.3

### Fixed
- `shieldci.memory_limit` reaches the PHPStan subprocess through `--memory-limit`, so analyzing a large project no longer exhausts the ambient limit while PHPStan builds its trees (#295)

## v1.12.2

### Fixed
- `fillable-foreign-key` no longer flags a model that declares no local `$fillable` or `$guarded` or builds `$fillable` dynamically, so one inheriting its mass-assignment configuration from a parent, including a vendor base the AST cannot follow into, is not reported (#293)

## v1.12.1

### Fixed
- `app-key-security` no longer reports a valid base64 `APP_KEY` containing `//` as malformed (#291)

## v1.12.0

### Changed
- Requires `shieldci/analyzers-core ^2.1` (was `^1.5`), which fixes a `TypeError` raised when `shieldci.environment_mapping` maps an environment to a non-string value (#282)

## v1.11.0

### Added
- `eloquent-n-plus-one` analyzes Blade templates, carrying each variable's model type and eager-loaded relations over from the controller that renders the view, so a relation lazily accessed inside a `@foreach` is reported on the Blade line and names the controller to eager-load it in (#279)

### Fixed
- `eloquent-n-plus-one` no longer reports an accessor on a model that defines no relationships, so reading `$user->full_name` inside a loop is not flagged (#279)

## v1.10.2

### Added
- `logic-in-blade` accepts a `max_foreach_depth` option, default 2 (#276)

### Fixed
- `blade-nested-foreach` flags only a nested `@foreach` that scans an unrelated collection to match each outer item, so iterating a group's own members, a lookup keyed by the outer item, or a relation no longer reports a bogus quadratic finding (#276)

## v1.10.1

### Fixed
- `EloquentModelDetector` resolves an `extends` chain by parent class name rather than collapsing the parent's whole file to one verdict, so a class whose parent shares a file with an anonymous `class ... extends Model` is no longer read as a model (#274)
- `mass-assignment-vulnerabilities` and `fillable-foreign-key` therefore stop reporting that class, and `service-container-resolution` stops being wrongly suppressed on it (#274)

## v1.10.0

### Changed
- `EloquentModelHelper`, which parses Eloquent mass-assignment configuration, moved into this package under `ShieldCI\Support` from the framework-agnostic `analyzers-core`, where Laravel-specific knowledge did not belong; behaviour is unchanged (#272)

### Fixed
- Model detection is unified behind a shared `EloquentModelDetector` across the model-aware analyzers, replacing ten private checks that disagreed on several class shapes (#271)
- Detection recognises a model extending a project or vendor base, an aliased Eloquent import and a modular `*\Models\*` namespace, and no longer treats a parentless class merely sitting in `App\Models` as a model (#271)
- `service-container-resolution` recognises `MorphPivot` as an Eloquent base, so a model extending it is no longer flagged for manual container resolution; it was the only detector in the package omitting it (#269)
- `fat-model` requires a `Models` namespace segment before treating a parent whose name ends in `Model` as a custom base, so a `*ViewModel` or `*ReadModel` subclass is no longer analysed as a fat model; a genuine base such as `App\Models\BaseModel` still counts (#270)

## v1.9.6

### Fixed
- `mixed-query-builder-eloquent` no longer flags a read-only class mixing `DB::table()` with Eloquent when it manages global scopes explicitly through `withoutGlobalScope()` and performs no query-builder writes, a deliberate cross-tenant pattern where the bypass is signalled; writes still flag (#262)
- `php-side-filtering` no longer flags a `filter()` or `reject()` predicate reading a JSON or array-cast sub-key, or a `data_get()` lookup, which have no portable SQL equivalent and so cannot be pushed into the query; a predicate on a plain column still flags (#263)
- `eloquent-n-plus-one` no longer flags the generate-until-unique idiom, an `exists()` query in a `while` condition whose probed variable is reassigned in the body being a bounded search rather than a per-row query (#264)

## v1.9.5

### Fixed
- `missing-database-transactions` resolves transaction delegation through the whole intra-class call graph rather than one hop, so a private helper protected by a caller's `DB::transaction()` only transitively is no longer flagged (#260)

## v1.9.4

### Fixed
- `cookie` reads middleware groups from the HTTP kernel rather than the router, completing the v1.9.3 fix, which still misfired during a full `shield:analyze` run because the analyzer suite resets the router mid-run (#259)

## v1.9.3

### Fixed
- `cookie` no longer reports `EncryptCookies` as unregistered when it sits in the Laravel 11+ default `web` middleware group (#258)

## v1.9.2

### Fixed
- `chunk-missing` reports a single-parent relationship read such as `$model->relation()->get()` as a warning rather than a failure, one parent's child set being far more often bounded than a table-wide scan (#256)

## v1.9.1

### Fixed
- `eloquent-n-plus-one` no longer flags a loop of `updateOrCreate`, `firstOrCreate` or `upsert`, which are deliberate per-row writes rather than an accidental read, nor seeders, migrations and factories, where looping upserts is the idiomatic pattern (#252)
- `missing-docblock` no longer flags a framework-contract method such as a Mailable, FormRequest, Middleware or Console Command override, each gated to its own base class so an identically named plain method is still flagged (#253)
- `missing-docblock` also skips a trivially self-documenting method and any controller method, every public one being a route action, and recommends only the tags a method actually needs (#253)
- `service-container-resolution` no longer flags container use in a framework-fixed context it had missed, namely an Eloquent `Scope` class, a model-event closure and middleware, and reports `FormRequest::authorize()` and `rules()` as Low, method injection being possible there; a binding stays High (#254)

## v1.9.0

### Added
- `SeededTableScanner` and `ModelTableResolver` (`ShieldCI\Support`) identify seeder-only reference tables and resolve a model's table, honouring an explicit `$table`, so an analyzer can exempt a bounded catalogue read from a large-dataset hint (#249)

### Fixed
- `mass-assignment-vulnerabilities` no longer errors out and loses every finding on a skipped destructuring slot such as `[, , $x] = ...`, whose list items are literal nulls, or on first-class callable syntax such as `Model::create(...)` (#247)
- `password-security` no longer reports a missing password rehash on Laravel 11+, where `Auth::attempt()` rehashes automatically and an unpublished `config/hashing.php` means enabled; an explicit `rehash_on_login = false`, and unset config on Laravel 9 and 10, still flag (#248)
- `chunk-missing` no longer flags a `foreach` over a small seeded reference table, which cannot cause the memory growth chunking guards against (#249)

## v1.8.8

### Fixed
- `mass-assignment-vulnerabilities` and `fillable-foreign-key` read mass-assignment configuration from the Laravel 12+ `#[Fillable]`, `#[Guarded]` and `#[Unguarded]` attributes used by the official starter kits, not only from properties (#242)
- `csrf-protection` no longer reports missing protection for a route file required inside a `->group(Closure)`, the Laravel 11+ skeleton form (#243)
- `login-throttling` no longer reports a missing rate limit when throttling lives in a FormRequest, recognising the starter-kit `LoginRequest::ensureIsNotRateLimited()` pattern (#244)
- `debug-log-level` drops the location and names the real lever, a platform environment variable or a service provider, for a runtime-injected log channel rather than pinning it to a `config/logging.php` line that does not describe it (#245)

## v1.8.7

### Added
- `opcache-enabled` scans `conf.d` drop-ins, pinning a directive tuned in a file such as `conf.d/10-opcache.ini` to that file and line (#240)

### Fixed
- `opcache-enabled` reports no line rather than falling back to line 1 when a directive has no active `php.ini` entry, which had made PHP defaults look like misconfigured active settings (#240)
- `opcache-enabled` converts `memory_consumption` to megabytes before comparing it against the threshold, having compared bytes against a megabyte value and so never fired (#240)

## v1.8.6

### Fixed
- `composer-validation` no longer reports a Critical validation failure when the `composer` binary is absent, as in a slimmed CI container, where `composer validate` exited 127 indistinguishably from a real schema error; JSON syntax is still validated (#238)

## v1.8.5

### Fixed
- A result no longer reads "failed" when suppression removed its last High or Critical issue: it downgrades to warning, or to passed when every issue was suppressed. Exit codes and score are unchanged (#236)

## v1.8.4

### Fixed
- `config-outside-config` no longer reports a long descriptive identifier as a possible hardcoded secret, skipping strings in identifier positions such as an array key or a `compact()` argument, which can never hold a credential; array values are still scanned (#235)

## v1.8.3

### Changed
- `fillable-foreign-key` reports only curated ownership and impersonation keys such as `user_id` and `owner_id`, extensible through `dangerous_patterns`; the generic `*_id` branch produced evidence-free findings and is removed, and the duplicate `$guarded = []` finding is left to `mass-assignment-vulnerabilities` (#232)

### Fixed
- `mass-assignment-vulnerabilities` also analyses `Authenticatable`, `Pivot` and `MorphPivot` models, so `$guarded = []` on a legacy `App\User` or a pivot outside `App\Models` is no longer missed (#233)

## v1.8.2

### Fixed
- `asset-cache-headers` skips on Laravel Vapor, which serves compiled assets from a CDN with platform-managed headers rather than from `APP_URL`, mirroring the existing Laravel Cloud skip (#231)

## v1.8.1

### Fixed
- `method-length` no longer flags a Filament 4 project, skipping a declarative fluent-builder method such as `form()` or `table()`, whose length reflects configuration rather than branching (#220)
- `missing-database-transactions` counts writes per callback closure, so sibling Filament action handlers are no longer summed together (#220)
- `file-permissions` reports a world-readable `.env` only in staging and production, so mode 644 on a developer machine is no longer Critical; a world-writable `.env` stays Critical everywhere (#221)
- `authentication-authorization` matches `public_routes` slash-insensitively with glob patterns, so `/welcome/*` covers `welcome/{employee}`, and suppresses a route group whose every nested route is explicitly public (#222)
- `service-container-resolution` no longer flags `app()` where no dependency injection is available to migrate to, such as a global helper function, a container-as-factory call or a Filament action closure; a binding is still flagged (#223)
- `php-side-filtering` reports one finding per `filter()` call rather than re-firing on downstream calls such as `->each()`, and no longer flags a closure filtering by an authorization check, which has no SQL equivalent (#224)
- `password-security` names a service provider's `boot()` method for `missing_password_defaults`, dropping the wrong `bootstrap/app.php` suggestion, and lists only the requirements it actually enforces (#225)
- `logic-in-blade` skips any path containing `/vendor/`, so a published vendor template is no longer flagged; the developer's own templates still are (#226)
- `shield:analyze --analyzer=X --report` and `--category=Y --report` skip the API upload with a warning rather than transmitting a partial scan as a full one; failure notifications and `--ci` runs are unaffected (#227)
- `missing-docblock` skips a Filament UI method and the `can*` authorization family, and skips migrations, factories and seeders entirely (#228)
- `view-caching` skips on Laravel Vapor, whose build resets Blade modification times and whose filesystem is read-only, making the comparison unreliable and `php artisan view:cache` unactionable (#229)

## v1.8.0

### Added
- Platform integration keys in `config/shieldci.php`: `token`, `project_id`, `api_url` and `report.send_to_api`, each with a `SHIELDCI_*` environment variable, send results to the ShieldCI dashboard through `shield:analyze --report`; the package still works fully offline without credentials (#202)
- API payloads and JSON output carry `pro_package_version` when `shieldci/laravel-pro` is installed (#202)

## v1.7.26

### Fixed
- `logic-in-blade` no longer reports "Unclosed @php block detected" for the single-statement form `@php($var = value)`, which it had treated as opening a block that no `@endphp` would ever close (#214)
- `password-security` no longer flags a Filament `dehydrateStateUsing` closure, whose return value is transformed form state rather than a plaintext password being stored (#213)

## v1.7.25

### Fixed
- `shield:analyze` no longer exhausts PHP memory when the pro analyzers are installed, which create private parsers the container cannot see and the existing cache clear therefore missed

## v1.7.24

### Changed
- Recommendations in `config-caching`, `session-driver`, `queue-driver`, `debug-log-level`, `app-key-security`, `logic-in-blade` and `xss-vulnerabilities` drop clauses that restated the same point, and each detected pattern now names its own context rather than sharing one category-level string

## v1.7.23

### Changed
- Every recommendation across the 73 analyzers is plain prose, with PHP syntax such as `Hash::make()`, `->method()`, `$var` and inline code removed, so each states why and what to do without embedding code
- `authentication-authorization` and `login-throttling` give version-aware recommendations, naming `bootstrap/app.php` on Laravel 11+ and `app/Http/Kernel.php` on Laravel 9 and 10

## v1.7.22

### Fixed
- `shield:analyze` no longer exhausts the PHP memory limit on a large project: the shared parser accumulated every file parsed across all 73 analyzers, and its cache is now cleared after each one
- Clearing that cache also removes false positives in `silent-failure` and `missing-database-transactions`, caused by name resolution mutating a cached tree between analyzers

## v1.7.21

### Changed
- `vulnerable-dependencies` and `frontend-vulnerable-dependencies` set `runInCI = false`, one calling an external API and the other spawning `npm audit`, work a pipeline usually has its own step for
- `shield:analyze` warns rather than calling `set_time_limit()` on Lambda, where the call is silently ignored, and points at the function timeout or `--ci` instead
- `AnalyzerManager` instantiates each analyzer once per run, sharing one pool between `getAnalyzers()` and `getSkippedAnalyzers()` rather than resolving all 73 classes twice

## v1.7.20

### Fixed
- `mass-assignment-vulnerabilities` no longer flags a model inheriting mass-assignment protection from a parent, such as one extending `Laravel\Sanctum\PersonalAccessToken`, walking the parent class through Composer's classmap before reporting

## v1.7.19

### Fixed
- `license-compliance` no longer flags `shieldci/*` packages, which ship without a public SPDX declaration and so reported the tool against itself

## v1.7.18

### Fixed
- `chunk-missing` no longer flags a derived-table query using `fromSub`, `joinSub`, `leftJoinSub` or `rightJoinSub`, whose bounds live in the subquery rather than a terminal method such as `limit()`; a plain `DB::table()->get()` is still flagged
- `chunk-missing` no longer flags a query passing `DB::raw()` inside `select([...])`, a correlated subquery in the select list signalling deliberate, bounded SQL

## v1.7.17

### Fixed
- `phpstan` and `shield:analyze` honour `SHIELDCI_TIMEOUT` set as an environment variable, where `env()` returns a string and the integer check silently fell back to the default

## v1.7.16

### Fixed
- `up-to-date-dependencies` skips on serverless runtimes, where Composer is not installed in the Lambda container
- `up-to-date-dependencies` reports `composer_version_check` metadata that reflects `--ignore-platform-reqs` when the dry run used it

## v1.7.15

### Fixed
- `up-to-date-dependencies` passes `--ignore-platform-reqs` on Vapor, serverless and Laravel Cloud, where the dry run executes on a different OS than the one that wrote `composer.lock` and so reported platform-specific packages as needing updates; genuinely outdated dependencies are still found

## v1.7.14

### Fixed
- `phpstan` no longer times out on AWS Lambda: the generated config limits PHPStan to one process, where 32 workers each cold-loading from a read-only filesystem exhausted memory first, writes `tmpDir` to the system temp directory, and takes its subprocess timeout from `shieldci.timeout` so it can be set below Vapor's own

## v1.7.13

### Fixed
- `xss-vulnerabilities` runs its live CSP check only in production and staging, which had produced false positives for developers on Docker, Valet or an ngrok tunnel (#193)
- `env-http-accessibility` runs only in production and staging, which had raised spurious Critical alerts where a local web server serves `.env` at a development URL (#194)
- `hsts-header` reads the argument to `forceHttps()`, so a literal `URL::forceHttps(false)` no longer counts as HTTPS enforcement; a call with no argument or a variable one still does (#195)

## v1.7.12

### Fixed
- `silent-failure` no longer flags an empty catch block carrying an explanatory comment of any wording, the comment's presence being evidence of a deliberate choice; a bare `//` with no text is still flagged

## v1.7.11

### Fixed
- `csrf-protection`, `xss-vulnerabilities`, `file-permissions` and `fillable-foreign-key` no longer prefix an issue message with its severity, as in "Critical: All routes excluded", which duplicated what the output layer already renders and could drift from it; 22 prefixes are removed (#190)
- `file-permissions` renames "Critical file" to "Sensitive file", that check carrying Medium, so the wording no longer contradicts the severity (#190)
- `missing-database-transactions` no longer counts a third-party static `::create()` as a database write, validating the class against Eloquent ancestry by reflection and an AST parent chain rather than the method name alone (#191)

## v1.7.10

### Fixed
- `frontend-vulnerable-dependencies` reports a real advisory title such as "ip-address has XSS in Address6 HTML-emitting methods" on npm 7+, whose audit format moves the details into each vulnerability's `via` array, where the analyzer had found no title and fallen back to "Known security vulnerability"
- `frontend-vulnerable-dependencies` no longer reports a transitive `via` entry as its own issue, which had duplicated findings for packages carrying no advisory of their own
- `Reporter` shows the issue message for a single finding at a file-only location, such as one in `package-lock.json`, where the location alone names no package

## v1.7.9

### Fixed
- `hsts-header` treats only a real `Strict-Transport-Security` header as evidence the header is set, so a comment merely mentioning HSTS no longer suppresses the finding (#187)
- `hsts-header` reads only the `require` section of `composer.json`, so a security package such as `bepsvpt/secure-headers` present only in `require-dev` no longer counts as production protection (#187)

## v1.7.8

### Fixed
- `missing-database-transactions` no longer flags a private method called only from inside a `DB::transaction()` closure, so the delegate pattern of an orchestrating method wrapping private helpers is read correctly; a method called from both inside and outside a transaction is still flagged (#186)

## v1.7.7

### Fixed
- `asset-cache-headers` skips on Laravel Cloud, which manages asset cache headers at the CDN with no lever available to the application (#185)

## v1.7.6

### Changed
- `env-file` no longer checks `.env` permissions, which `file-permissions` already owns with a more thorough implementation, so one problem stopped producing two findings; it still checks for `.env` in public directories, real credentials in `.env.example` and git hygiene (#184)

### Fixed
- `xss-vulnerabilities` parses Content-Security-Policy directives individually, so `style-src 'unsafe-inline'` is flagged only in its own directive and a sound policy such as `default-src 'none'; style-src 'unsafe-inline'` no longer passes by matching the string anywhere in the header (#183)

## v1.7.5

### Fixed
- `opcache-enabled` and `php-ini` no longer report unactionable findings on Laravel Cloud, which documents only `memory_limit` as settable; on Docker both still check the directives an application can change (#182)
- `asset-cache-headers` reports short-lived cache headers rather than missing ones on Laravel Cloud, which always applies a default `Cache-Control` to asset responses; the recommendation is unchanged, long-lived caching of versioned assets being safe given Cloud's deploy-triggered purge (#182)

## v1.7.4

### Fixed
- `authentication-authorization` no longer reports unsafe auth usage for `Auth::user()`, `auth()->user()` or `$request->user()` written inside a heredoc, nowdoc or string literal, such as a documentation block quoting the pattern (#180)
- `up-to-date-dependencies` no longer reports "Production and development dependencies are not up-to-date" for a project installed with `--no-dev`, reading `vendor/composer/installed.json` to scope the dry run and classify what it finds as production-only (#181)

## v1.7.3

### Fixed
- `file-permissions` and `directory-write-permissions` skip on Docker, where the image and host volume mounts own file ownership, making a `chmod` recommendation unactionable (#179)
- `mysql-single-server-optimization` skips on Docker, where MySQL runs in its own container and TCP is the correct transport rather than a Unix socket (#179)
- `env-file` skips only its permission check on Docker and still looks for `.env` in public directories and in git (#179)
- `php-ini` stops flagging `allow_url_fopen`, `allow_url_include` and `expose_php` on Docker, which the base image sets; `display_errors`, `log_errors` and `ignore_repeated_errors` are still checked (#179)

## v1.7.2

### Fixed
- `env-file-exists`, `env-variables-complete`, `env-file` and `env-example-documented` skip on Laravel Cloud, which writes a managed `.env` at fixed permissions and injects its own variables into the container (#178)
- `directory-write-permissions` skips on Laravel Cloud, which lists `php artisan storage:link` as unnecessary because symlinks do not survive a deploy (#178)
- `file-permissions` drops only its `.env` entry on Laravel Cloud and still checks every directory (#178)
- `php-ini` stops flagging `allow_url_fopen`, `allow_url_include` and `expose_php` on Laravel Cloud, which a container cannot override; `display_errors` and `log_errors` are still checked (#178)

## v1.7.1

### Added
- `shield:analyze` warns when `APP_ENV` holds a non-standard value such as `production-eu` that `shieldci.environment_mapping` does not cover, rather than silently skipping every environment-scoped analyzer (#174)

### Fixed
- `debug-mode` flags `APP_DEBUG=true` only when `APP_ENV` is `production` or `staging`, so a name such as `dev`, `qa` or `sandbox` is treated as non-production rather than unrecognised (#175)

## v1.7.0

### Changed
- `MessageHelper` and `InlineSuppressionParser` moved to `analyzers-core`, so callers import them from `ShieldCI\AnalyzersCore\Support` and the copies under `src/Support/` are gone

## v1.6.10

### Changed
- `Issue::$code` is removed and the issue-type identifier, such as `'missing-env'` or `'phpstan'`, now lives in `metadata['code']`, following the `analyzers-core` change that dropped the property (#169)

### Fixed
- `config-caching` no longer flags cached config on Laravel Vapor, where the platform caches during bootstrap whatever `APP_ENV` says (#170)
- `php-ini` reads a boolean directive set to `Off` as explicitly disabled rather than ambiguously empty, `ini_get()` returning `''` for both; a genuinely empty value such as `allow_url_fopen =` still warns (#171)

## v1.6.9

### Fixed
- `file-permissions` no longer flags `config/*.php` on Laravel Vapor, where Lambda extracts the deployment zip with execute bits set although the files are not writable; `.env.production` and `.env.prod` are dropped from the list too, never existing on Vapor
- `xss-vulnerabilities` runs no live CSP header check on an API-only app, which previously always reported a missing `Content-Security-Policy` because the login-route lookup fell back to the root URL
- `composer-validation` spawns no `composer validate` subprocess on a serverless runtime, where the binary is absent; JSON syntax is still validated in pure PHP, and a Vapor project analyzed locally or in CI still runs the full check
- `php-ini` checks neither `log_errors` nor `display_startup_errors` on serverless, where CloudWatch captures stderr and startup errors never reach an HTTP response; `allow_url_fopen` is still checked
- `route-caching` no longer flags Laravel Vapor, whose CLI blocks `php artisan route:cache` because the Lambda filesystem is read-only at runtime
- `session-driver` adopts the shared `AnalyzesMiddleware` trait, gaining the vendor-route filter it lacked, which had produced false positives where a vendor package injects web-group routes
- `session-driver` defaults to running rather than surfacing an unhandled exception when an unusual container configuration makes reflection fail
- `directory-write-permissions` no longer flags Laravel Vapor, where `bootstrap/cache` reads as unwritable although Vapor overlays writable paths from `/tmp` at runtime
- `env-file-exists`, `env-example-documented`, `env-variables-complete`, `env-file`, `frontend-vulnerable-dependencies` and `asset-minification` skip on serverless, where Vapor strips `.env`, `.env.example`, `webpack.mix.js` and frontend lock files from the deployment
- `stable-dependencies` runs no `--prefer-stable` dry run when `composer.json` already sets `prefer-stable`, where it surfaced ordinary upgrades rather than instability; the lock file is still checked for genuinely unstable versions

## v1.6.8

### Fixed
- `queue-driver` no longer warns about the `database` driver in a testing environment, matching the guard the `sync` driver check already had, and sets `runInCI = false`
- `session-driver`, `env-example-documented` and `env-variables-complete` set `runInCI = false`, since each reads a runtime condition that CI runners deliberately differ on

## v1.6.7

### Fixed
- `missing-database-transactions` counts only the larger branch of a plain if/else toward the threshold, since both branches can never run together
- `missing-database-transactions` no longer flags a multi-level property chain such as `$this->stripe->customers->update()`, which calls an external service client rather than the query builder
- `missing-docblock` requires `@return` on a PHP 8 union type only when a member is generic, such as `array` or `mixed`, so a union of concrete classes like `Response|JsonResponse` no longer conflicts with Pint's `no_superfluous_phpdoc_tags`
- `directory-write-permissions` no longer reports a missing storage symlink on an API-only app, that link being web-specific; write permission checks still run everywhere
- `custom-error-pages` no longer flags an API-only app, since the stateless check now reads a defined-but-unused `web` group and vendor-injected web routes correctly
- `env-file` no longer reports a Stripe test key or sandbox token in `.env.example` as a committed secret, those tokens being shareable by design
- `frontend-vulnerable-dependencies` no longer warns "No lock file found" for a project whose `package.json` declares no dependencies
- `csrf-protection` finds API route files by scanning `app/Providers/*.php` for route-group registrations rather than guessing from a `routes/*/api.php` filename
- `login-throttling` resolves paths through `realpath()` before comparing them, which had mismatched on macOS where `/tmp` resolves to `/private/tmp`

## v1.6.6

### Fixed
- `csrf-protection` finds route files through `getPhpFiles()`, so configured exclude patterns are respected and a route file in a subdirectory such as `routes/api/` is picked up

## v1.6.5

### Added
- Laravel 13 support: `illuminate/*` widened to `^9.0|^10.0|^11.0|^12.0|^13.0` and `orchestra/testbench` to `^7.0|^8.0|^9.0|^10.0|^11.0`, with CI covering Laravel 10 on PHP 8.1 to 8.3, Laravel 11 on 8.2 to 8.4, Laravel 12 on 8.2 to 8.5 and Laravel 13 on 8.3 to 8.5

## v1.6.4

### Fixed
- The `configuration` field reaches API payloads and JSON output with its real contents rather than `[]`, which four reconstructions of the readonly `AnalysisReport` in `AnalyzeCommand` had been dropping

## v1.6.3

### Changed
- `missing-database-transactions`, `mixed-query-builder-eloquent`, `php-side-filtering`, `silent-failure` and `service-container-resolution` show the offending line with surrounding context on each issue

## v1.6.2

### Added
- `shield:analyze --format=json` shows a progress bar on stderr naming the running analyzer, rendered only when stderr is a TTY so a piped run stays clean

### Changed
- Status messages go to stderr rather than stdout, so `--format=json` piped to `jq` is no longer corrupted by interleaved text
- `--output` suppresses stdout, writing the report to the file and printing only a confirmation, rather than also dumping the report to the console

## v1.6.1

### Fixed
- The suppressed-issues note sits directly under its analyzer status line rather than a blank line below it

## v1.6.0

### Added
- JSON output and the API payload carry a top-level `configuration` key holding the configuration the run actually used, including runtime changes such as `--ci` turning on `ci_mode`
- A suppressed issue is now reported rather than silently dropped, appearing in a `suppressed_issues` array on its analyzer result with full detail and a block naming its type, `inline`, `config` or `baseline`, and the rule that matched
- The run summary breaks suppressed counts down by type, and the console notes them per analyzer, as in "Passed (2 issues suppressed)"

## v1.5.19

### Fixed
- `shield:analyze --analyzer=<id>` no longer errors with "Analyzer(s) not found" when the named analyzer exists but was skipped, whether for `runInCI = false` under `--ci` or an environment condition as in `hsts-header`; an unknown id still errors, a skipped one warns and appears in the output under its display name

## v1.5.18

### Fixed
- `stable-dependencies`, `up-to-date-dependencies`, `vulnerable-dependencies`, `license-compliance` and `frontend-vulnerable-dependencies` attach no code snippet or line number to an issue pointing at `composer.lock`, `package-lock.json` or `yarn.lock`, which are generated rather than hand-edited; `composer.json` snippets are unchanged

## v1.5.17

### Fixed
- `naming-convention` no longer checks the string value of `protected $table` for plural snake_case, since a developer setting it explicitly is overriding Laravel's default on purpose and PSR conventions govern identifiers rather than string literals

## v1.5.16

### Changed
- Score excludes skipped analyzers from the denominator, so a project whose applicable checks all pass scores 100% in CI however many analyzers `runInCI = false` skipped
- The report card moves its "Not Applicable" row last and drops its percentage columns, the row being context rather than a scored metric

## v1.5.15

### Changed
- `env-file` sets `runInCI = false`, since it checks for `.env` files that CI runners intentionally omit in favour of injected environment variables

### Fixed
- `Reporter::hyperlink()` writes plain text instead of an OSC 8 escape sequence when `CI` is set or no capable terminal is detected, since a log viewer that does not implement OSC 8 swallowed the URL and rendered it invisible

## v1.5.14

### Changed
- `env-file-exists`, `file-permissions`, `cache-prefix-configuration` and `directory-write-permissions` set `runInCI = false`, since each reads a condition the CI runner's setup dictates rather than the developer's code

## v1.5.13

### Fixed
- `mixed-query-builder-eloquent` reports the query builder line rather than the Eloquent one, since the query builder call is the offending statement and the right anchor for inline suppression
- `service-container-resolution` no longer flags an Eloquent model, a `ShouldQueue` class or a service provider, where constructor injection is impractical or the serialization lifecycle bypasses `__construct`; issue locations now use relative paths like every other analyzer
- `silent-failure` no longer reports Low for a broad catch that both logs the exception and uses the exception variable; High for no logging and Medium for an unused variable are unchanged

## v1.5.12

### Fixed
- `missing-database-transactions` no longer flags a guard clause, an `if` with no `else` ending in `return` or `throw`, since its writes sit on a path that always terminates before the main flow and cannot break atomicity with it

## v1.5.11

### Added
- `eloquent-n-plus-one` detects through a registry rather than guesswork: `EloquentModelRelationshipScanner` scans every model first to build relationship, attribute and accessor registries, which a second pass looks up, so an unknown variable type no longer produces a false positive
- `eloquent-n-plus-one` matches a column-constrained eager load such as `with('project:id,uuid,name')`, stripping the colon suffix before comparing relationship names

### Fixed
- `fat-model` reports no line number for a class-level issue such as method count or lines of code, which no single line causes; a complexity issue keeps its method start line
- `helper-function-abuse` counts distinct helper functions per class rather than total calls, so a class calling `config()` seven times carries one implicit dependency rather than seven; thresholds are rescaled to High at 10 distinct helpers and Medium at 5
- `logic-in-blade` no longer flags the `@props` and `@aware` component directives, which compile to framework-internal PHP containing `array_filter`

## v1.5.10

### Fixed
- `chunk-missing` no longer flags a `foreach` whose variable name happens to match a query-assigned variable in a different method of the same class, since assignments now reset on entry to each method, function and closure
- `chunk-missing` no longer flags a `->pluck(...)->all()` chain, where `all()` converts an in-memory `Collection` to an array rather than fetching every row

## v1.5.9

### Added
- `InlineSuppressionParser` recognises `@shieldci-ignore` inside a multi-line docblock, scanning back through the block when the line above a finding closes one, so the tag works in a standalone docblock or alongside existing `@param` and `@return` tags

## v1.5.8

### Changed
- `custom-error-pages` reads its required template list from `shieldci.analyzers.reliability.custom-error-pages.required_templates`, falling back to the default seven, so the list can be overridden without editing the published config

### Fixed
- `custom-error-pages` recommends only the templates actually missing, so a project that already has `404.blade.php` no longer sees it listed

## v1.5.7

### Fixed
- `unused-global-middleware` no longer flags `TrustProxies` and `TrustHosts` on Laravel 11+, where the framework injects them as defaults rather than the developer registering them
- `unused-global-middleware` reports against `bootstrap/app.php` on Laravel 11+ rather than the `app/Http/Kernel.php` that does not exist there, and its `HandleCors` recommendation names `withMiddleware()`

## v1.5.6

### Added
- `BootstrapRouteParser::getThrottleProtectedRouteFiles()` detects route files registered with any `throttle:*` middleware, in string or array form, on their group in `bootstrap/app.php`

### Fixed
- `login-throttling` no longer flags a route file whose group already carries throttle middleware in `bootstrap/app.php`, such as `Route::prefix('api/v1')->middleware(['api', 'throttle:api.rest'])->group(...)`
- `login-throttling` no longer flags a token management endpoint such as `GET /token/verify`, since the `token` and `oauth` keywords now trigger a check only on the credential-submitting methods `POST`, `any` and `match`

## v1.5.5

### Added
- `BootstrapRouteParser::getApiRegisteredRouteFiles()` detects route files registered under the `api` middleware group, reading both `require` statements in `routes/api.php` and `Route::middleware('api')->group(base_path(...))` chains in `bootstrap/app.php`

### Fixed
- `csrf-protection` no longer flags an API route file such as `routes/api-v1.php` registered under the `api` group through `withRouting(then: ...)`, which authenticates by Sanctum token and must not carry `web` middleware
- `BootstrapRouteParser::chainContainsMiddleware()` recognises the array form `->middleware(['api', 'throttle:api.rest'])`, not only the string form

## v1.5.4

### Fixed
- `fillable-foreign-key` reports each issue at the offending `$fillable` entry rather than the `protected $fillable = [` line, so an `@shieldci-ignore` comment placed on that entry is no longer ignored
- `naming-convention` reports a property or constant violation at its own line rather than the parent statement, so inline suppression works there too
- `password-security` reports a weak `password_hash()` option at the offending array entry rather than the call line

## v1.5.3

### Added
- `BootstrapRouteParser` (`ShieldCI\Support`) detects route files covered by the `web` middleware group through external registration, reading both `require` statements in `routes/web.php` and `Route::middleware('web')->group(base_path(...))` chains in `bootstrap/app.php`

### Fixed
- `csrf-protection` no longer flags a route file given `web` middleware externally through `withRouting(then: ...)`, such as `Route::middleware('web')->group(base_path('routes/auth.php'))`, since the file inherits CSRF protection from the group
- `login-throttling` no longer flags a login route in one of those externally registered files, since throttling applied to the whole `web` group covers it

## v1.5.2

### Changed
- `authentication-authorization` parses route files through a `RouteAuthVisitor` AST pass rather than 17 regular expressions, so multi-line chains and unusual indentation are read correctly

### Fixed
- `authentication-authorization` recognises a custom auth middleware class applied to a group as `Route::middleware(ClassName::class)->group()`, which a name-resolution ordering problem previously left unresolved
- `authentication-authorization` inherits middleware through a multi-segment chain such as `Route::prefix('api')->middleware('auth')->group()`
- `authentication-authorization` maps a legacy string route handler, `'Controller@method'` or `'Controller'`, to its controller method for auth statistics

## v1.5.1

### Fixed
- `authentication-authorization` no longer flags an invokable controller on a plain `Route::get()` route, since an unauthenticated GET marks the method intentionally public in the same way as `index` and `show`
- `authentication-authorization` no longer flags `FormRequest::authorize()` returning true when the request is injected into an auth-gated controller action, and skips orphaned `FormRequest` classes
- `authentication-authorization` no longer flags `Auth::user()`, `auth()->user()` or `$request->user()` inside a controller method that route or controller middleware verifiably protects

## v1.5.0

### Added
- `--category` accepts comma-separated values, so `--category=security,performance` runs both in one pass
- `AnalyzerManager::getByCategories()` filters the registered analyzer pool to any number of categories at once
- `shield:analyze` warns when `--analyzer` and `--category` are passed together, making explicit that `--category` is ignored

### Changed
- `--category` help text documents the comma-separated form

## v1.4.0

### Added
- `--ci` flag on `shield:analyze` — activates CI mode directly from the command line without any environment variable or config file change

### Changed
- CI mode is now activated exclusively via `--ci` on `shield:analyze` (and the existing `--ci` on `shield:baseline`); the `SHIELDCI_CI_MODE` env var path is removed

### Removed
- `ci_mode` key from `config/shieldci.php` — the `SHIELDCI_CI_MODE` environment variable is no longer read; use `--ci` instead (`ci_mode_analyzers` and `ci_mode_exclude_analyzers` remain unchanged)

## v1.3.0

### Added
- `CiEnvironmentDetector::resolvePrNumber()` — auto-detects the pull-request / merge-request number from CI env vars across all 7 supported providers; GitHub falls back from `GITHUB_REF_NUMBER` to parsing `refs/pull/N/` from `GITHUB_REF`
- `CiEnvironmentDetector::resolveRepository()` — resolves `owner/repo` from CI env vars (GitHub, GitLab, CircleCI, Bitbucket, Travis CI; Azure DevOps and Jenkins are skipped — their vars don't reliably produce this format)
- `CiEnvironmentDetector::resolveBaseBranch()` — resolves the PR target branch from CI env vars; absent on non-PR builds
- `--git-pr-number`, `--git-repository`, `--git-base-branch` CLI flags on `shield:analyze` (CLI takes priority over auto-detected env vars, matching the `--git-branch` / `--git-commit` pattern)
- `pr_number`, `repository`, `base_branch` fields in report metadata (`POST /api/reports`) and failure notification payloads (`POST /api/reports/failure`) — only present when on a PR build or when the corresponding CLI flag is set

## v1.2.0

### Added
- `CiEnvironmentDetector` class that auto-detects the active CI provider and resolves git branch/commit without manual configuration
- Supported providers: GitHub Actions, GitLab CI, CircleCI, Bitbucket, Azure DevOps, Jenkins, Travis CI
- Priority chain for branch and commit resolution: CLI flags (`--git-branch`, `--git-commit`) → CI platform env vars → `git` shell fallback
- `ci_provider` field in report metadata (`POST /api/reports`) and failure notification payloads (`POST /api/reports/failure`) — only present when a known CI system is detected

## v1.1.0

### Added
- Platform failure notifications: `shield:analyze` now POSTs to `/api/reports/failure` whenever analysis exits early, so the ShieldCI dashboard can record and surface failures that never produced a report
- `AnalysisFailureReason` enum with four cases: `InvalidOptions`, `AllCategoriesDisabled`, `NoAnalyzersRan`, `UncaughtException`
- `FailureNotification` value object whose `toArray()` output mirrors the `/api/reports` shape (`laravel_version` and `package_version` are top-level fields)
- `ClientInterface::sendFailureNotification()` / `ShieldCIClient` implementation posting to `POST /api/reports/failure`
- Failure notifications are sent silently — any API error is swallowed so notifications never interrupt command flow

## v1.0.12

### Fixed
- `AuthenticationAnalyzer` now detects custom auth middleware classes used via `->middleware(ValidateApiToken::class)` by introspecting the middleware source file for auth signals (`bearerToken()`, `AuthenticationException`, `getPassword()`, `AuthenticatesRequests`, `Auth\Factory`)
- `AuthenticationAnalyzer` no longer silently skips entire `api.php` files when sanctum/passport is mentioned — unprotected routes in mixed api.php files are now correctly flagged

### Changed
- **Breaking:** `public_routes` config now uses exact path matching instead of keyword matching — entries must be full paths starting with `/` (e.g. `'/webhooks/stripe'` instead of `'webhook'`). Default `/login` no longer matches `/auth/login`; add `/auth/login` explicitly if needed
- Default public routes updated: removed `'webhook'` and `'verify'`, added `/password/reset`, `/password/email`, `/email/verify` as exact paths
- Removed route name matching (`->name('auth.login')`) — only route URI paths are matched

## v1.0.11

### Fixed
- `CookieSecurityAnalyzer` no longer false-positives on `env()` calls with secure defaults (e.g. `'same_site' => env('SESSION_SAME_SITE', 'lax')` was incorrectly flagged as weak SameSite protection)
- `CookieSecurityAnalyzer` now detects insecure `env()` defaults for `http_only` and `secure` checks (e.g. `env('SESSION_HTTP_ONLY', false)` was previously missed)
- `HSTSHeaderAnalyzer` now resolves `env()` defaults when detecting HTTPS-only apps and checking session cookie security (e.g. `'secure' => env('SESSION_SECURE_COOKIE', true)` is now recognised as HTTPS-only)
- Added `resolveConfigValue()` helper and `envHasDefault` flag to `InspectsCode` trait for correct `env()` default resolution in config array parsing

## v1.0.10

### Fixed
- `AuthenticationAnalyzer` no longer false-positives on nested public route URIs (e.g. `/auth/login`, `/api/v1/register`) — the public-route regex now allows path segments before the keyword
- `AuthenticationAnalyzer` no longer false-positives on dotted public route names (e.g. `auth.login`, `admin.auth.register`) — the route-name regex now allows dotted prefixes
- Recommendation text now mentions the `public_routes` config option as an alternative to `->middleware("guest")`

## v1.0.9

### Fixed
- `SqlInjectionAnalyzer` no longer false-positives on table/column name concatenation in `*Raw()` fragment methods (e.g. `->orderByRaw('(col/' . $table . '.goal) ASC')`) — only direct user input sources (`$_GET`, `$_POST`, `request()`, `Request::input()`) are flagged (#97)
- `SqlInjectionAnalyzer` no longer false-positives on structural concatenation in `DB::select/insert/update/delete` when bindings are present (e.g. `DB::select('...IN (' . $placeholders . ')', $bindings)`) — the presence of bindings indicates parameterized query awareness (#97)

## v1.0.8

### Fixed
- `MassAssignmentAnalyzer` recommendations no longer suggest `request()->validated()` as a universal alternative — clarified that `validated()` requires a `FormRequest` subclass, with `request()->only([...])` as the universal safe option (#96)

## v1.0.7

### Fixed
- `HSTSHeaderAnalyzer` no longer false-positives on multi-line header definitions (e.g. `$response->headers->set(\n  'Strict-Transport-Security',\n  'max-age=31536000; includeSubDomains'\n)`) — now gathers a context window across subsequent lines (#95)
- `includeSubDomains` and `preload` directive checks are now case-insensitive per RFC 6797

## v1.0.6

### Added
- `--triggered-by` option to `shield:analyze` for tracking how analysis was triggered (manual, ci_cd, scheduled)
- `--git-branch` and `--git-commit` options for attaching git context to reports
- `TriggerSource` enum for type-safe trigger source handling
- `total_issues` and `issues_by_severity` fields in report summary
- Report metadata enrichment: PHP version, environment, app name, OS, and git context

### Changed
- `Reporter` now resolves package version via `Composer\InstalledVersions` instead of parsing `composer.json`
- Report timestamps are always UTC
- Aligned platform API endpoints for forward compatibility

## v1.0.5

### Fixed
- `XssAnalyzer` no longer flags literal-output ternaries inside `<script>` tags as JavaScript XSS (e.g. `{{ $coll->contains(request()->route()->getName()) ? 'true' : 'false' }}`) — both branches are string/boolean/numeric/null literals so the output can never contain user-controlled data

## v1.0.4

### Fixed
- Remove `preload` from HSTS missing-header recommendation to match default config (`require_preload => false`) and avoid encouraging an irreversible browser preload list submission

## v1.0.3

### Fixed
- `AuthenticationAnalyzer` now recognises `Route::middleware('guest')->group()` wrappers so routes inside guest groups are no longer false-positived as "missing auth middleware"
- Route groups using array syntax (`Route::group(['middleware' => 'guest', ...])`) are also recognised
- Controller methods pointed to by routes in guest groups are correctly marked as intentionally public
- Improved recommendation strings to mention `->middleware("guest")` as a valid alternative for intentionally public routes

## v1.0.2

### Fixed
- Fix "Documentation URL:" never appearing in console output by using `getDocsUrl()` accessor instead of raw `docsUrl` property in `AnalyzeCommand`

## v1.0.1

### Fixed
- Widen `larastan/larastan` from `^2.0` to `^2.0|^3.0` and `phpstan/phpstan` from `^1.10` to `^1.10|^2.0` to fix installation on Laravel 12 projects (#89)

## v1.0.0

First stable release. Graduated from 14 pre-release versions (v0.1.0–v0.1.13).

### Highlights
- 73 production-ready analyzers across 5 categories
- PHPStan Level 9, 98%+ test coverage, Laravel 9–12 support

### Analyzers (73 total)
- 22 Security (OWASP Top 10 2021 coverage)
- 18 Performance
- 13 Reliability (includes PHPStan integration with 13 categories)
- 5 Code Quality
- 15 Best Practices

### Features
- `shield:analyze` command with category/analyzer/format/output filtering
- `shield:baseline` command for gradual adoption
- Baseline comparison (`--baseline`) — only report new issues
- Inline suppression (`@shieldci-ignore`) support
- Code snippets with syntax highlighting and env variable redaction
- Severity-aware results (resultBySeverity) for granular issue tiers
- CI mode for fast pipeline-friendly analysis
- Configurable fail conditions (severity threshold + score threshold)
- Don't-report list for informational-only analyzers
- Ignore-errors config with glob/wildcard pattern matching
- Environment mapping for multi-environment deployments
- Human-readable analyzer names in CLI output
- Laravel Vapor support (OpcacheAnalyzer, PHPIniAnalyzer)

### Quality
- AST-based analysis for security analyzers (migrated from regex)
- Extensive false-positive reduction (10+ analyzers improved)
- Passwordless project detection
- PHPStan Faker/Carbon/Eloquent scope handling
