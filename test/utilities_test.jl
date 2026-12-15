@testset "assert_dict_keys" begin
    @test_throws ErrorException PkgAuthentication.assert_dict_keys(Dict(), "foo"; msg = "")
    @test PkgAuthentication.assert_dict_keys(Dict("foo" => 0), "foo"; msg = "") === nothing
    @test_throws ErrorException PkgAuthentication.assert_dict_keys(Dict("bar" => 0), "foo"; msg = "")

    @test PkgAuthentication.assert_dict_keys(Dict("foo" => 0, "bar" => 0), "foo", "bar"; msg = "") ===
        nothing
    @test PkgAuthentication.assert_dict_keys(Dict("foo" => 0), "foo", "bar"; msg = "") === nothing
    @test PkgAuthentication.assert_dict_keys(Dict("bar" => 0), "foo", "bar"; msg = "") === nothing
    @test_throws ErrorException PkgAuthentication.assert_dict_keys(Dict(), "foo", "bar"; msg = "")
    @test_throws ErrorException PkgAuthentication.assert_dict_keys(
        Dict("baz" => 0), "foo", "bar"; msg = ""
    )

    @test PkgAuthentication.detectwsl() isa Bool
end

@testset "device_token_request_body" begin
    @test String(take!(PkgAuthentication.device_token_request_body(; client_id = "foo"))) ==
        "client_id=foo"
    @test String(
        take!(PkgAuthentication.device_token_request_body(; client_id = "foo", scope = "bar"))
    ) == "client_id=foo&scope=bar"
    @test String(
        take!(PkgAuthentication.device_token_request_body(; client_id = "foo", device_code = "bar"))
    ) == "client_id=foo&device_code=bar"
    @test String(
        take!(PkgAuthentication.device_token_request_body(; client_id = "foo", grant_type = "bar"))
    ) == "client_id=foo&grant_type=bar"
    @test String(
        take!(
            PkgAuthentication.device_token_request_body(;
                client_id = "foo", scope = "bar", device_code = "baz", grant_type = "qux"
            ),
        ),
    ) == "client_id=foo&scope=bar&device_code=baz&grant_type=qux"
    @test String(
        take!(
            PkgAuthentication.device_token_request_body(;
                client_id = "foo", scope = nothing, device_code = nothing, grant_type = nothing
            ),
        ),
    ) == "client_id=foo"
end

@testset "url_error" begin
    https_server = "https://juliahub.example.com"
    http_server = "http://localhost:8888/"
    ok(url, server = https_server) = PkgAuthentication.url_error(url, server) === nothing

    # Accepted
    @test ok("https://juliahub.example.com/auth/device?user_code=ABCD-1234")
    @test ok("https://auth.example.com/device?user_code=X&client_id=device")
    @test ok("https://juliahub.example.com/a%20b/c?d=e#frag")
    @test ok("HTTPS://juliahub.example.com/")
    @test ok("http://localhost:8888/auth/device?user_code=X", http_server)
    @test ok("https://localhost:8888/auth/device", http_server)

    # Scheme
    @test !ok("http://juliahub.example.com/auth/device")  # no downgrade from an https server
    @test !ok("file:///C:/Windows/System32/calc.exe")
    @test !ok("file://attacker/share/x.exe")
    @test !ok("ms-settings://x")
    @test !ok("javascript://x")

    # Not absolute URLs
    @test !ok("C:\\Windows\\System32\\calc.exe")
    @test !ok("\\\\attacker\\share\\x.exe")
    @test !ok("//attacker/share")
    @test !ok("https://")
    @test !ok("/auth/device")
    @test !ok("")

    # Characters that a shell or cmd.exe would interpret
    for bad in [" ", "\"", "^", "|", "<", ">", "`", "\\", "{", "}", "\n", "\r", "\t", "\0", "\e", "é"]
        @test !ok("https://juliahub.example.com/x?a=1$(bad)b")
    end
    @test !ok("https://x/?a=1&calc.exe & echo pwned")
    @test !ok("https://x/\"&calc.exe&\"")
    @test !ok("-a/System/Applications/Calculator.app")

    # Non-strings from JSON
    @test !ok(nothing)
    @test !ok(42)
    @test !ok(["https://x/"])
end

@testset "open_browser refuses unsafe URLs" begin
    @test_throws ArgumentError PkgAuthentication.open_browser("https://x/?a=1&calc.exe & echo pwned")
    @test_throws ArgumentError PkgAuthentication.open_browser("file:///etc/passwd")
    @test_throws ArgumentError PkgAuthentication.open_browser("C:\\pocC.bat")
end

@testset "state machine rejects server-supplied URLs" begin
    server = "https://juliahub.example.com"
    # Device flow: verification_uri_complete is rejected before anything is opened
    for bad in ["https://juliahub.example.com/device?a=1&calc.exe & echo pwned", "file:///C:/x.bat"]
        state = PkgAuthentication.RequestLogin(
            server, "auth", "",
            Dict{String, Any}(
                "verification_uri_complete" => bad, "device_code" => "dc", "expires_in" => 60
            ),
            "https://juliahub.example.com/auth/token",
            "https://juliahub.example.com/auth/renew",
        )
        @test PkgAuthentication.step(state) isa PkgAuthentication.GenericError
    end
    # Classic flow: the challenge response is appended to the URL
    state = PkgAuthentication.RequestLogin(server, "auth", "challenge", "x&calc.exe & y", "", "")
    @test PkgAuthentication.step(state) isa PkgAuthentication.GenericError

    # A stored refresh URL that fails validation is not sent the refresh token
    for bad in ["http://juliahub.example.com/renew", "file:///tmp/x", "not a url"]
        token = Dict{String, Any}("refresh_token" => "secret", "refresh_url" => bad)
        state = PkgAuthentication.NeedRefresh(server, "auth", token)
        @test (@test_logs (:warn,) PkgAuthentication.step(state)) isa
            PkgAuthentication.NoAuthentication
    end
end

@testset "url_error host checks" begin
    server = "https://juliahub.example.com"
    ok(url) = PkgAuthentication.url_error(url, server) === nothing
    @test ok("https://juliahub.example.com:8443/x")
    @test ok("https://127.0.0.1:8888/")
    @test ok("https://[::1]:8443/x")
    @test ok("https://internal_host.example.com/")
    @test !ok("https://@/")
    @test !ok("https://:/x")
    @test !ok("https://:8443/x")
    @test !ok("https://juliahub.example.com@evil.example/")
    @test !ok("https://user:pass@juliahub.example.com/")
    @test !ok("https://juliahub.example.com:/x")
    @test !ok("https://juliahub.example.com:123456/x")
    @test !ok("https://.example.com/")
    @test !ok("https://juliahub%2eexample.com/")
end

@testset "checked_refresh_url" begin
    server = "https://juliahub.example.com"
    good = "https://juliahub.example.com/auth/renew/token.toml/device/"
    @test PkgAuthentication.checked_refresh_url(good, server) == good
    for bad in ["", "/auth/renew", "http://juliahub.example.com/renew", "file:///tmp/x", nothing, 1]
        @test (@test_logs (:warn,) PkgAuthentication.checked_refresh_url(bad, server)) == ""
    end
end

@testset "classic login URL tolerates whitespace around the challenge response" begin
    opened = String[]
    PkgAuthentication.register_open_browser_hook(url -> push!(opened, url))
    try
        server = "https://juliahub.example.com"
        state = PkgAuthentication.RequestLogin(server, "auth", "challenge", "abc123\n", "", "")
        @test PkgAuthentication.step(state) isa PkgAuthentication.ClaimToken
        @test opened == ["https://juliahub.example.com/auth/response?abc123"]
    finally
        PkgAuthentication.clear_open_browser_hook()
    end
end
