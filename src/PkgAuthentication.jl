module PkgAuthentication

import Downloads
import JSON
import Pkg
import Random
import TOML

include("helpers.jl")

const pkg_server_env_var_name = "JULIA_PKG_SERVER"

## abstract state types

abstract type State end

step(state::State) =
    throw(ArgumentError("no step function defined for this state: `$(state)`"))

struct Success <: State
    token::Dict{String, Any}
end
Base.show(io::IO, ::Success) = print(io, "Success(<REDACTED>)")

abstract type Failure <: State end

## authentication state machine

function _assert_pkg_server_env_var_is_set()
    if isempty(get(ENV, pkg_server_env_var_name, ""))
        msg = "The `$(pkg_server_env_var_name)` environment variable must be set and non-empty"
        throw(ErrorException(msg))
    end
    return nothing
end

"""
    authenticate(server::AbstractString; kwargs...)

Starts interactive (blocking) browser-based Pkg server authentication for the Pkg
server specified by `server`. Also sets the `$(pkg_server_env_var_name)` environment
variable to `server`.

`server` must be the URL of a valid Pkg server.

## Keyword arguments
- `modify_environment::Bool = true`: Set the `$(pkg_server_env_var_name)` environment variable to `server`. In package code, this should probably be set to `false`, so that the package would not have unexpected global side effects.

## Example usage

```julia
julia> PkgAuthentication.authenticate("my-pkg-server.example.com")
```
"""
function authenticate(
        server::AbstractString;
        auth_suffix::Union{String, Nothing} = nothing,
        force::Union{Bool, Nothing} = nothing,
        tries::Union{Integer, Nothing} = nothing,
        modify_environment::Bool = true,
    )::Union{Success, Failure}
    if modify_environment
        ENV[pkg_server_env_var_name] = server
    end
    # Even if `modify_environment` is `false`, we still need to set the environment
    # variable for the duration of the `authenticate` call.
    return withenv(pkg_server_env_var_name => server) do
        authenticate(;
            auth_suffix = auth_suffix,
            force = force,
            tries = tries,
        )
    end
end

"""
    authenticate()

Starts interactive (blocking) browser-based Pkg server authentication for the Pkg
server specified in the `$(pkg_server_env_var_name)` environment variable.

Before calling this method, the `$(pkg_server_env_var_name)` environment variable
must be set to the URL of a valid Pkg server.

## Example usage

```julia
julia> PkgAuthentication.authenticate()
```
"""
function authenticate(;
        auth_suffix::Union{String, Nothing} = nothing,
        force::Union{Bool, Nothing} = nothing,
        tries::Union{Integer, Nothing} = nothing,
    )::Union{Success, Failure}
    if auth_suffix === nothing
        # If the user does not provide the `auth_suffix` kwarg, we will append
        # "/auth" at the end of the Pkg server URL.
        #
        # If the user does provide the `auth_suffix` kwarg, we will append
        # "/$(auth_suffix)" at the end of the Pkg server URL.
        auth_suffix = "auth"
    end
    if force === nothing
        force = false
    end
    if tries === nothing
        tries = 1
    end
    if tries < 1
        throw(ArgumentError("`tries` must be greater than or equal to one"))
    end

    _assert_pkg_server_env_var_is_set()

    server = pkg_server()
    server = rstrip(server, '/')

    local state

    for _ in 1:tries
        initial = force ? NoAuthentication : NeedAuthentication

        state = initial(server, auth_suffix)
        try
            while !(isa(state, Success) || isa(state, Failure))
                @debug "Calling step(::$(typeof(state)))"
                state = step(state)
            end
        catch err
            state = GenericError((err, catch_backtrace()))
        end
        if state isa Success
            break
        end
    end

    return state
end

## initial states

"""
Checks if a syntactically valid auth.toml token file exists for the requested server
(but does not check whether it has expired or not). Proceeds to HasToken if it exists,
or NoAuthentication if not.
"""
struct NeedAuthentication <: State
    server::String
    auth_suffix::String
end
Base.show(io::IO, s::NeedAuthentication) =
    print(io, "NeedAuthentication($(s.server), $(s.auth_suffix))")

function step(state::NeedAuthentication)::Union{HasToken, NoAuthentication}
    path = token_path(state.server)
    if isfile(path)
        restrict_token_file(path)
        toml = TOML.parsefile(path)
        if is_token_valid(toml)
            return HasToken(state.server, state.auth_suffix, mtime(path), toml)
        else
            return NoAuthentication(state.server, state.auth_suffix)
        end
    else
        return NoAuthentication(state.server, state.auth_suffix)
    end
end

"""
Attempts to acquire an OAuth challenge from the Pkg server. If successful, proceeds
to RequestLogin, or to Failure otherwise.
"""
struct NoAuthentication <: State
    server::String
    auth_suffix::String
end
Base.show(io::IO, s::NoAuthentication) =
    print(io, "NoAuthentication($(s.server), $(s.auth_suffix))")

function device_client_id()
    return get(ENV, "JULIA_PKG_AUTHENTICATION_DEVICE_CLIENT_ID", "device")
end

# Constructs the body if the device authentication flow requests, in accordance with
# the Sections 3.1 and 3.4 of RFC8628 (https://datatracker.ietf.org/doc/html/rfc8628).
# Returns an IOBuffer() object that can be passed to Downloads.download(input=...).
function device_token_request_body(;
        client_id::AbstractString,
        scope::Union{AbstractString, Nothing} = nothing,
        device_code::Union{AbstractString, Nothing} = nothing,
        grant_type::Union{AbstractString, Nothing} = nothing,
    )
    b = IOBuffer()
    write(b, "client_id=", client_id)
    if !isnothing(scope)
        write(b, "&scope=", scope)
    end
    if !isnothing(device_code)
        write(b, "&device_code=", device_code)
    end
    if !isnothing(grant_type)
        write(b, "&grant_type=", grant_type)
    end
    return seek(b, 0)
end

# Query the /auth/configuration endpoint to get the refresh url and
# device authentication endpoints. Returns a Dict with the following
# fields:
# - `auth_flows`::Vector{String}: The authentication mechanisms supported
#   by the server. Eg: ["classic", "device"]
# - `device_token_refresh_url`::String: The refresh URL for refreshing the auth
#   token
# - `device_authorization_endpoint`::String: The endpoint that must
#   be called to initiate device flow authentication. This field is
#   only present when device flow is enabled on the server.
# - `device_token_endpoint`::String: The endpoint that should be called to
#   retrieve the authentication token after the user has approved
#   the authorization request. This field is only present when device
#   flow is enabled on the server.
function get_auth_configuration(state::NoAuthentication)
    output = IOBuffer()
    auth_suffix = isempty(state.auth_suffix) ? "auth" : state.auth_suffix
    response = Downloads.request(
        "$(state.server)/$(auth_suffix)/configuration";
        method = "GET",
        output = output,
        throw = false,
        headers = ["Accept" => "application/json"],
    )

    if response isa Downloads.Response && response.status == 200
        body = nothing
        content = String(take!(output))
        try
            body = Dict(JSON.parse(content))
        catch ex
            @debug "Request for well known configuration returned: ", content
            return Dict{String, Any}()
        end

        if body !== nothing
            @assert !haskey(body, "auth_flows") || !("device" in body["auth_flows"]) ||
                (
                haskey(body, "device_authorization_endpoint") &&
                    haskey(body, "device_token_endpoint") &&
                    haskey(body, "device_token_refresh_url")
            )
            return body
        end
    end

    return Dict{String, Any}()
end

function assert_interactive_allowed()
    name = "JULIA_PKGAUTHENTICATION_ALLOW_INTERACTIVE"
    str = strip(get(ENV, name, "true"))
    b = parse(Bool, str)
    if !b
        error("Interactive authentication has been disallowed via the environment variable: $name=$str")
    end
    return nothing
end

function step(state::NoAuthentication)::Union{RequestLogin, Failure}
    auth_config = get_auth_configuration(state)
    scope = get(auth_config, "device_token_scope", nothing)
    is_device = "device" in get(auth_config, "auth_flows", [])
    if is_device
        # These endpoints come from the server's reply and are sent the device code,
        # so they must be well-formed http(s) URLs. (The refresh URL is only needed
        # later; an invalid one is dropped below rather than failing the login.)
        for key in ("device_authorization_endpoint", "device_token_endpoint")
            msg = url_error(auth_config[key], state.server)
            msg === nothing || return GenericError("Invalid `$key` in auth configuration: $msg")
        end
    end
    refresh_url = if is_device
        checked_refresh_url(get(auth_config, "device_token_refresh_url", ""), state.server)
    else
        ""
    end
    success, challenge, body_or_response = if is_device
        fetch_device_code(state, auth_config["device_authorization_endpoint"], scope)
    else
        initiate_browser_challenge(state)
    end
    if success
        return RequestLogin(
            state.server,
            state.auth_suffix,
            challenge,
            body_or_response,
            get(auth_config, "device_token_endpoint", ""),
            refresh_url,
        )
    else
        return HttpError(body_or_response)
    end
end

function fetch_device_code(
        state::NoAuthentication,
        device_endpoint::AbstractString,
        device_scope::Union{AbstractString, Nothing},
    )
    output = IOBuffer()
    response = Downloads.request(
        device_endpoint;
        method = "POST",
        input = device_token_request_body(;
            client_id = device_client_id(),
            scope = device_scope,
        ),
        output = output,
        throw = false,
        headers = Dict(
            "Accept" => "application/json", "Content-Type" => "application/x-www-form-urlencoded"
        ),
    )
    if response isa Downloads.Response && response.status == 200
        body = nothing
        content = String(take!(output))
        try
            body = Dict(JSON.parse(content))
        catch ex
            @debug "Request for device code returned: ", content
            return false, "", response
        end

        if body !== nothing
            return true, "", body
        end
    end
    return false, "", response
end

function initiate_browser_challenge(state::NoAuthentication)
    output = IOBuffer()
    challenge = Random.randstring(32)
    response = Downloads.request(
        "$(state.server)/$(state.auth_suffix)/challenge";
        method = "POST",
        input = IOBuffer(challenge),
        output = output,
        throw = false,
    )
    if response isa Downloads.Response && response.status == 200
        # The reply is the raw response string, which may end in a newline. Strip it
        # once here so the login URL and the /claimtoken request use the same value.
        return true, challenge, String(strip(String(take!(output))))
    else
        return false, challenge, response
    end
end

## intermediate states

"""
If the token is valid (i.e. not expired, based on the expiry times in the auth.toml
file), proceeds to Success. Otherwise, proceeds to NeedRefresh.
"""
struct HasToken <: State
    server::String
    auth_suffix::String
    mtime::Float64
    token::Dict{String, Any}
end
Base.show(io::IO, s::HasToken) =
    print(io, "HasToken($(s.server), $(s.auth_suffix), $(s.mtime), <REDACTED>)")

function step(state::HasToken)::Union{NeedRefresh, Success}
    expiry = get(state.token, "expires_at", get(state.token, "expires", 0))
    expires_in = get(state.token, "expires_in", Inf)
    if min(expiry, expires_in + state.mtime) < time()
        return NeedRefresh(state.server, state.auth_suffix, state.token)
    else
        return Success(state.token)
    end
end

"""
Attempts to acquire a new access token by using the refresh token in the auth.toml.
If the refresh succeeds, it will proceed to HasNewToken, or to NoAuthentication if it
fails.
"""
struct NeedRefresh <: State
    server::String
    auth_suffix::String
    token::Dict{String, Any}
end
Base.show(io::IO, s::NeedRefresh) =
    print(io, "NeedRefresh($(s.server), $(s.auth_suffix), <REDACTED>)")

function step(state::NeedRefresh)::Union{HasNewToken, NoAuthentication}
    refresh_url = state.token["refresh_url"]
    msg = url_error(refresh_url, state.server)
    if msg !== nothing
        # Do not send the refresh token to an invalid URL (e.g. one stored in an
        # auth.toml written by an older version); authenticate from scratch instead.
        @warn "Ignoring stored refresh URL: $msg"
        return NoAuthentication(state.server, state.auth_suffix)
    end
    refresh_token = state.token["refresh_token"]
    output = IOBuffer()
    response = Downloads.request(
        refresh_url;
        method = "GET",
        headers = ["Authorization" => "Bearer $refresh_token"],
        output = output,
        throw = false,
    )
    # errors are recoverable by just getting a new token:
    if response isa Downloads.Response && response.status == 200
        try
            body = TOML.parse(String(take!(output)))
            let msg = "token refresh response"
                assert_dict_keys(body, "access_token", "id_token"; msg = msg)
                assert_dict_keys(body, "expires_in"; msg = msg)
                assert_dict_keys(body, "expires", "expires_at"; msg = msg)
            end
            if haskey(body, "refresh_url")
                # This is written to auth.toml, where Pkg itself also reads it
                body["refresh_url"] = checked_refresh_url(body["refresh_url"], state.server)
            end
            @info("Successfully refreshed token")
            return HasNewToken(state.server, body)
        catch err
            @debug "invalid body received while refreshing token" exception = (
                err, catch_backtrace(),
            )
        end
        @info "Did not refresh token, could not json parse ", response
        return NoAuthentication(state.server, state.auth_suffix)
    else
        @info "Did not refresh token, got non 200 response ", response
        @debug "request for refreshing token failed" response
        return NoAuthentication(state.server, state.auth_suffix)
    end
end

function assert_dict_keys(dict::Dict, keys...; msg::AbstractString)
    any(haskey(dict, key) for key in keys) && return nothing
    return if length(keys) == 1
        error("Key '$(first(keys))' not present in $msg")
    else
        keys = join(string.("'", keys, "'"), ", ")
        error("None of $keys present in $msg")
    end
end

"""
Takes the token from the previous step and writes it to the auth.toml file. In order
to handle potential race conditions with other writes, it will check that the write
was successful, and will try again if it fails. If the write was successful, it proceeds
to Success, or retries HasNewToken if it was not. May proceed to Failure if there is an
unexpected failure.
"""
struct HasNewToken <: State
    server::String
    token::Dict{String, Any}
    tries::Int
end
Base.show(io::IO, s::HasNewToken) = print(io, "HasNewToken($(s.server), <REDACTED>, $(s.tries))")

HasNewToken(server, token) = HasNewToken(server, token, 0)
function step(state::HasNewToken)::Union{HasNewToken, Success, Failure}
    if state.tries >= 3
        return GenericError("Failed to write token.")
    end
    path = token_path(state.server)
    try
        write_token_file(path, state.token)
        if TOML.parsefile(path) == state.token
            return Success(state.token)
        else
            return HasNewToken(state.server, state.token, 0)
        end
    catch err
        @debug "failed to write token" exception = (err, catch_backtrace())
        return GenericError("Failed to write token.")
    end
end

"""
Presents the in-browser step of the OAuth authentication process to the user
(e.g. by opening the Pkg server's login page in the user's browser). Proceeds to
ClaimToken immediately, or to Failure if there was an unexpected failure.
"""
struct RequestLogin <: State
    server::String
    auth_suffix::String
    challenge::String
    response::Union{String, Dict{String, Any}}
    device_token_endpoint::String
    device_token_refresh_url::String
end
Base.show(io::IO, s::RequestLogin) = print(
    io,
    "RequestLogin($(s.server), $(s.auth_suffix), <REDACTED>, $(s.response), $(s.device_token_endpoint), $(s.device_token_refresh_url))",
)

function step(state::RequestLogin)::Union{ClaimToken, Failure}
    is_device = !isempty(state.device_token_endpoint)
    url = if is_device
        string(state.response["verification_uri_complete"])
    else
        "$(state.server)/$(state.auth_suffix)/response?$(state.response)"
    end
    # The URL is (partly) chosen by the server; it is handed to the OS to open.
    msg = url_error(url, state.server)
    msg === nothing || return GenericError("Refusing to open login URL from server: $msg")

    success = open_browser(url)
    if success && is_device
        # In case of device tokens, timeout for challenge is received in the initial request.
        return ClaimToken(
            state.server,
            state.auth_suffix,
            state.challenge,
            state.response,
            Inf,
            time(),
            state.response["expires_in"],
            5,
            0,
            20,
            state.device_token_endpoint,
            state.device_token_refresh_url,
        )
    elseif success
        return ClaimToken(
            state.server,
            state.auth_suffix,
            state.challenge,
            state.response,
            state.device_token_endpoint,
            state.device_token_refresh_url,
        )
    else # this can only happen for the browser hook
        return GenericError("Failed to execute open_browser hook.")
    end
end

"""
Starts polling the Pkg server's OAuth token claiming endpoint, returning to ClaimToken
while the polling is happening. Proceeds to HasNewToken if it successfully acquires a
token, or to Failure if the polling times out, or there is an unexpected error.
"""
struct ClaimToken <: State
    server::String
    auth_suffix::String
    challenge::Union{Nothing, String}
    response::Union{String, Dict{String, Any}}
    expiry::Float64
    start_time::Float64
    timeout::Float64
    poll_interval::Float64
    failures::Int
    max_failures::Int
    device_token_endpoint::String
    device_token_refresh_url::String
end
Base.show(io::IO, s::ClaimToken) = print(
    io,
    "ClaimToken($(s.server), $(s.auth_suffix), <REDACTED>, $(s.response), $(s.expiry), $(s.start_time), $(s.timeout), $(s.poll_interval), $(s.failures), $(s.max_failures), $(s.device_token_endpoint), $(s.device_token_refresh_url))",
)

ClaimToken(
    server,
    auth_suffix,
    challenge,
    response,
    device_token_endpoint,
    device_token_refresh_url,
    expiry = Inf,
    failures = 0,
) =
    ClaimToken(
    server,
    auth_suffix,
    challenge,
    response,
    expiry,
    time(),
    180,
    5,
    failures,
    20,
    device_token_endpoint,
    device_token_refresh_url,
)

function step(state::ClaimToken)::Union{ClaimToken, HasNewToken, Failure}
    if time() > state.expiry || (time() - state.start_time) / 1.0e6 > state.timeout # server-side or client-side timeout
        return GenericError("Timeout waiting for user to authenticate in browser.")
    end

    if state.failures > state.max_failures
        return GenericError("Too many failed attempts.")
    end

    sleep(state.poll_interval)

    output = IOBuffer()
    is_device = !isempty(state.device_token_endpoint)
    if is_device
        output = IOBuffer()
        response = Downloads.request(
            state.device_token_endpoint;
            method = "POST",
            input = device_token_request_body(;
                client_id = device_client_id(),
                device_code = state.response["device_code"],
                grant_type = "urn:ietf:params:oauth:grant-type:device_code",
            ),
            output = output,
            throw = false,
            headers = Dict(
                "Accept" => "application/json",
                "Content-Type" => "application/x-www-form-urlencoded",
            ),
        )
    else
        data = JSON.json(
            Dict(
                "challenge" => state.challenge,
                "response" => state.response,
            )
        )
        response = Downloads.request(
            "$(state.server)/$(state.auth_suffix)/claimtoken";
            method = "POST",
            input = IOBuffer(data),
            output = output,
            throw = false,
        )
    end

    if response isa Downloads.Response && response.status == 200 && !is_device
        body = try
            Dict(JSON.parse(String(take!(output))))
        catch err
            return ClaimToken(
                state.server,
                state.auth_suffix,
                state.challenge,
                state.response,
                state.expiry,
                state.start_time,
                state.timeout,
                state.poll_interval,
                state.failures + 1,
                state.max_failures,
                state.device_token_endpoint,
                state.device_token_refresh_url,
            )
        end

        if haskey(body, "token")
            token = body["token"]
            if token isa AbstractDict && haskey(token, "refresh_url")
                token["refresh_url"] = checked_refresh_url(token["refresh_url"], state.server)
            end
            return HasNewToken(state.server, token)
        elseif haskey(body, "expiry") # time at which the response/challenge pair will expire on the server
            return ClaimToken(
                state.server,
                state.auth_suffix,
                state.challenge,
                state.response,
                body["expiry"],
                state.start_time,
                state.timeout,
                state.poll_interval,
                state.failures,
                state.max_failures,
                state.device_token_endpoint,
                state.device_token_refresh_url,
            )
        else
            return ClaimToken(
                state.server,
                state.auth_suffix,
                state.challenge,
                state.response,
                state.expiry,
                state.start_time,
                state.timeout,
                state.poll_interval,
                state.failures + 1,
                state.max_failures,
                state.device_token_endpoint,
                state.device_token_refresh_url,
            )
        end
    elseif response isa Downloads.Response && response.status == 200
        body = Dict(JSON.parse(String(take!(output))))
        body["expires"] = body["expires_in"] + Int(floor(time()))
        body["expires_at"] = body["expires"]
        body["refresh_url"] = state.device_token_refresh_url
        return HasNewToken(state.server, body)
    elseif response isa Downloads.Response && response.status in [401, 400] && is_device
        return ClaimToken(
            state.server,
            state.auth_suffix,
            state.challenge,
            state.response,
            state.expiry,
            state.start_time,
            state.timeout,
            state.poll_interval,
            state.failures + 1,
            state.max_failures,
            state.device_token_endpoint,
            state.device_token_refresh_url,
        )
    else
        return HttpError(response)
    end

    return state
end

## errors

struct GenericError{T} <: Failure
    reason::T
end
Base.show(io::IO, err::GenericError{<:Tuple}) = Base.showerror(io, err.reason[1], err.reason[2]; backtrace = true)

abstract type HttpError <: Failure end

struct ClientError{T} <: HttpError
    reason::T
end

struct ServerError{T} <: HttpError
    reason::T
end

struct OtherHttpError{T} <: HttpError
    reason::T
end

function HttpError(response::Downloads.Response)::HttpError
    if 400 <= response.status < 500
        return ClientError(response)
    elseif 500 <= response.status < 600
        return ServerError(response)
    else
        return OtherHttpError(response)
    end
end

function HttpError(response::Downloads.RequestError)::HttpError
    return ClientError(response.message)
end

## utils

# The token file holds bearer credentials, so it is kept readable by its owner only
# (0600). Its directory is tightened to 0700 only when it is the per-server
# `servers/<host>` directory, which holds nothing else: the legacy `<depot>/token.toml`
# location and `JULIA_PKG_TOKEN_PATH` can name the depot or any other directory, and
# those may be shared on purpose. On Windows the mode bits do not apply: the file
# inherits its directory's ACL.
is_private_token_dir(file::AbstractString) =
    basename(file) == "auth.toml" && basename(dirname(dirname(file))) == "servers"

# A symlinked token file is written through, as `open(path, "w")` did, rather than
# replaced by a regular file.
function resolve_token_path(path::AbstractString)
    islink(path) || return path
    try
        return realpath(path)
    catch
        return path # a dangling link is replaced
    end
end

function restrict_token_file(path::AbstractString)
    Sys.isunix() || return nothing
    file = resolve_token_path(path)
    try
        filemode(file) & 0o077 == 0 || chmod(file, 0o600)
        if is_private_token_dir(file)
            dir = dirname(file)
            filemode(dir) & 0o077 == 0 || chmod(dir, 0o700)
        end
    catch err
        @debug "could not restrict the permissions of the token file" path exception = err
    end
    return nothing
end

function write_token_file(path::AbstractString, token::AbstractDict)
    file = resolve_token_path(path)
    dir = dirname(file)
    isempty(dir) && (dir = ".")
    if is_private_token_dir(file)
        mkpath(dirname(dir)) # the depot and servers/ keep the umask: they may be shared
        if !isdir(dir)
            try
                mkdir(dir; mode = 0o700)
            catch
                isdir(dir) || rethrow() # another process created it first
            end
        end
    else
        mkpath(dir)
    end
    # mktemp creates the file 0600 before any secret is written to it. Renaming it over
    # the token file means readers see the old file or the new one, never a partial or
    # missing one. `mv(...; force = true)` is not used: before Julia 1.13 it deletes the
    # destination first.
    tmp, io = mktemp(dir; cleanup = false)
    try
        TOML.print(io, token)
        close(io)
        Sys.isunix() && chmod(tmp, 0o600)
        Base.Filesystem.rename(tmp, file)
    catch
        close(io)
        rm(tmp; force = true)
        rethrow()
    end
    restrict_token_file(file)
    return nothing
end

is_new_auth_mechanism() =
    isdefined(Pkg, :PlatformEngines) &&
    isdefined(Pkg.PlatformEngines, :get_server_dir) &&
    isdefined(Pkg.PlatformEngines, :register_auth_error_handler)

is_token_valid(toml) =
    get(toml, "id_token", nothing) isa AbstractString &&
    get(toml, "refresh_token", nothing) isa AbstractString &&
    get(toml, "refresh_url", nothing) isa AbstractString &&
    (
    get(toml, "expires_at", nothing) isa Union{Integer, AbstractFloat} ||
        get(toml, "expires", nothing) isa Union{Integer, AbstractFloat}
)

@static if Base.VERSION >= v"1.4-"
    const pkg_server = Pkg.pkg_server
else
    # This function does not exist in Julia 1.3
    function pkg_server()
        server = get(ENV, "JULIA_PKG_SERVER", "https://pkg.julialang.org")
        isempty(server) && return nothing
        startswith(server, r"\w+://") || (server = "https://$server")
        return rstrip(server, '/')
    end
end

@static if Base.VERSION >= v"1.10-" # TODO: change this to 1.9 once the nightlies have updated
    const _get_server_dir = Pkg.PlatformEngines.get_server_dir
else
    function _get_server_dir(
            url::AbstractString,
            server::AbstractString,
        )
        server === nothing && return nothing
        url == server || startswith(url, "$server/") || return nothing
        m = match(r"^\w+://(?:[^\\/@]+@)?([^\\/:]+)(?:$|/|:)", server)
        if m === nothing
            @warn "malformed Pkg server value" server
            return nothing
        end
        joinpath(Pkg.depots1(), "servers", m.captures[1])
    end
end

function get_server_dir(
        url::AbstractString,
        server::Union{AbstractString, Nothing} = pkg_server(),
    )
    server_dir_pkgauth = _get_server_dir(url, server)
    server_dir_pkg = Pkg.PlatformEngines.get_server_dir(url, server)
    if server_dir_pkgauth != server_dir_pkg
        msg =
            "The PkgAuthentication server directory is not equal to the Pkg server directory. " *
            "Unexpected behavior may occur."
        @warn msg server_dir_pkgauth server_dir_pkg
    end
    return server_dir_pkgauth
end

function token_path(url::AbstractString)
    @static if is_new_auth_mechanism()
        server_dir = get_server_dir(url)
        if server_dir !== nothing
            return joinpath(server_dir, "auth.toml")
        end
    end
    # older auth mechanism uses a different token location
    default = joinpath(Pkg.depots1(), "token.toml")
    return get(ENV, "JULIA_PKG_TOKEN_PATH", default)
end

# Characters allowed in URLs received from the server: the RFC 3986 unreserved and
# reserved characters, plus '%' for percent-encoding. Notably excludes whitespace,
# control characters, non-ASCII characters, and `"`, `\`, `<`, `>`, `^`, `|`,
# `` ` ``, `{`, `}` (which have special meaning to shells and to cmd.exe).
const SAFE_URL_REGEX = r"^[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+\z"

# A host name (letters, digits, '-', '_', '.'), IPv4 address or bracketed IPv6
# address, optionally followed by a port number.
const HOST_PORT_REGEX = r"^(?:[A-Za-z0-9_](?:[A-Za-z0-9\-_.]*[A-Za-z0-9_])?|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?\z"

"""
    url_error(url, server) -> Union{Nothing, String}

Checks a URL received from the authentication `server` (an endpoint from its
configuration, a stored refresh URL, or a login page to open in the browser).
Returns `nothing` if it is acceptable, or a message explaining why it is not.

The URL must be an absolute `https://` URL (or `http://` if `server` itself uses
`http://`, e.g. for local testing) made up only of characters valid in a URL.
"""
function url_error(url, server::AbstractString)
    url isa AbstractString || return "expected a string, got $(typeof(url))"
    isempty(url) && return "URL is empty"
    occursin(SAFE_URL_REGEX, url) || return "URL contains characters that are not allowed"
    m = match(r"^([A-Za-z][A-Za-z0-9+.\-]*)://([^/?#]*)", url)
    m === nothing && return "not an absolute URL"
    scheme = lowercase(m.captures[1])
    allowed = startswith(lowercase(server), "http://") ? ("https", "http") : ("https",)
    scheme in allowed ||
        return "URL scheme must be $(join(allowed, " or ")), got '$(scheme)'"
    # The authority must be a plain host name or IP address with an optional port:
    # no userinfo ("user@host"), which could disguise the real host.
    occursin(HOST_PORT_REGEX, m.captures[2]) ||
        return "URL must have a plain host name, got '$(m.captures[2])'"
    port = match(r":([0-9]+)\z", m.captures[2])
    (port === nothing || parse(Int, port.captures[1]) <= 65535) ||
        return "URL has an invalid port number"
    return nothing
end

"""
    checked_refresh_url(url, server) -> String

Returns `url` if it passes [`url_error`](@ref), or an empty string (with a warning)
otherwise. The refresh URL is stored in auth.toml and later sent the refresh token,
both by PkgAuthentication and by Pkg itself, so an invalid one must not be stored.
An empty refresh URL makes the next refresh fail, which leads to a fresh login.
"""
function checked_refresh_url(url, server::AbstractString)
    msg = url_error(url, server)
    msg === nothing && return String(url)
    @warn "Ignoring refresh URL from authentication server; you will need to log in again when the token expires: $msg"
    return ""
end

const OPEN_BROWSER_HOOK = Ref{Union{Base.Callable, Nothing}}(nothing)

function register_open_browser_hook(f::Base.Callable)
    if !hasmethod(f, Tuple{AbstractString})
        throw(ArgumentError("Browser hook must be a function taking a single URL string argument."))
    end
    return OPEN_BROWSER_HOOK[] = f
end

function clear_open_browser_hook()
    return OPEN_BROWSER_HOOK[] = nothing
end

function open_browser(url::AbstractString)
    assert_interactive_allowed()
    # Defense in depth: callers should already have validated the URL against the
    # server with url_error. Never hand anything but a plain http(s) URL to the OS.
    if !occursin(SAFE_URL_REGEX, url) || !occursin(r"^https?://"i, url)
        throw(ArgumentError("Refusing to open a URL that is not a plain http(s) URL."))
    end
    @debug "opening auth in browser"
    printstyled(
        "Authentication required: please authenticate in browser.\n";
        color = :yellow,
        bold = true,
    )
    printstyled(
        """
        The authentication page should open in your browser automatically, but you may need to switch to the opened window or tab. If the authentication page is not automatically opened, you can authenticate by manually opening the following URL: """;
        color = :yellow,
    )
    printstyled("$url\n"; color = :light_blue)
    try
        if OPEN_BROWSER_HOOK[] !== nothing
            try
                OPEN_BROWSER_HOOK[](url)
                return true
            catch err
                @info "error executing browser hook" exception = (err, catch_backtrace())
                return false
            end
        elseif Sys.iswindows() || detectwsl()
            # Hand the URL to the Windows default handler without cmd.exe, which
            # would interpret characters such as & and | in the URL.
            run(`rundll32.exe url.dll,FileProtocolHandler $url`; wait = false)
        elseif Sys.isapple()
            run(`open $url`; wait = false)
        elseif Sys.islinux() || Sys.isbsd()
            run(`xdg-open $url`; wait = false)
        end
    catch err
        @warn "There was a problem opening the authentication URL in a browser, please try opening this URL manually to authenticate." url,
            error = err
    end
    return true
end

"""
    install(server::AbstractString; maxcount = 3) -> PkgAuthentication.Uninstall

Install Pkg authentication hooks for the Pkg server specified by `server`. Also
sets the `$(pkg_server_env_var_name)` environment variable to `server`.

`server` must be the URL of a valid Pkg server.

`maxcount` determines the number of retries.

!!! compat "Julia 1.4"
    Pkg authentication hooks require at least Julia 1.4. On earlier versions, this
    method will instead force authentication immediately.

## Example usage

```julia
julia> PkgAuthentication.install("my-pkg-server.example.com")

julia> PkgAuthentication.install("my-pkg-server.example.com"; maxcount = 5)
```
"""
function install(server::AbstractString; maxcount::Integer = 3)
    ENV[pkg_server_env_var_name] = server
    return install(; maxcount = maxcount)
end

"""
    install(; maxcount = 3) -> PkgAuthentication.Uninstall

Install Pkg authentication hooks for the Pkg server specified in the `$(pkg_server_env_var_name)`
environment variable.

Before calling this method, the `$(pkg_server_env_var_name)` environment variable
must be set to the URL of a valid Pkg server.

`maxcount` determines the number of retries.

You can call the returned object (no arguments) to uninstall the Pkg authentication hooks.

!!! compat "Julia 1.4"
    Pkg authentication hooks require at least Julia 1.4. On earlier versions, this
    method will instead force authentication immediately.

## Example usage

```julia
julia> PkgAuthentication.install()
PkgAuthentication.Uninstall (call this object to remove Pkg hooks)

julia> PkgAuthentication.install(; maxcount = 5)
PkgAuthentication.Uninstall (call this object to remove Pkg hooks)
```
"""
function install(; maxcount::Integer = 3)
    if maxcount < 1
        throw(ArgumentError("`maxcount` must be greater than or equal to one"))
    end
    _assert_pkg_server_env_var_is_set()
    server = String(pkg_server())
    auth_handler = generate_auth_handler(maxcount)
    uninstall_hook = @static if PkgAuthentication.is_new_auth_mechanism()
        Pkg.PlatformEngines.register_auth_error_handler(server, auth_handler)
    else
        # old Julia versions don't support auth hooks, so let's authenticate now and be done with it
        authenticate(server)
        # the returned Uninstall will be a silent no-op
        nothing
    end
    return Uninstall(uninstall_hook)
end

function generate_auth_handler(maxcount::Integer)
    auth_handler =
        (url, server, err) -> begin
        failed_auth_count = 0
        ret = authenticate(server; tries = 2)
        if ret isa Success
            failed_auth_count = 0
            @debug "Authentication successful."
        else
            failed_auth_count += 1
            if failed_auth_count >= maxcount
                printstyled("\nAuthentication failed.\n\n"; color = :red, bold = true)
                return true, false # handled, but Pkg shouldn't try again
            else
                printstyled("\nAuthentication failed. Retrying...\n\n"; color = :yellow, bold = true)
            end
        end
        return true, true # handled, and Pkg should try again now
    end
    return auth_handler
end

"""
    struct Uninstall

Wrapper around the closure returned by `Pkg.PlatformEngines.register_auth_error_handler`.
Calling this object will remove the Pkg authentication hooks.

```julia
julia> uninstall = PkgAuthentication.install()
PkgAuthentication.Uninstall (call this object to remove Pkg hooks)

julia> uninstall()
```
"""
struct Uninstall
    f::Union{Base.Callable, Nothing}
end
(c::Uninstall)() = isnothing(c.f) ? nothing : c.f()
function Base.show(io::IO, ::MIME"text/plain", ::Uninstall)
    return print(io, "PkgAuthentication.Uninstall (call this object to remove Pkg hooks)")
end

include("precompile.jl")

end # module
