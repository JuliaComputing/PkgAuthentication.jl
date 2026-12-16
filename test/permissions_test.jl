const TOML = PkgAuthentication.TOML

token(n) = Dict{String, Any}(
    "access_token" => "FAKE-ACCESS-$n",
    "id_token" => "FAKE-ID-$n",
    "refresh_token" => "FAKE-REFRESH-$n",
    "refresh_url" => "https://localhost/refresh",
    "expires_at" => 1,
)
mode(path) = filemode(path) & 0o777

@testset "per-server auth.toml" begin
    mktempdir() do root
        reference = mkpath(joinpath(root, "reference")) # created with the process umask
        depot = joinpath(root, "depot")
        file = joinpath(depot, "servers", "example.com", "auth.toml")

        PkgAuthentication.write_token_file(file, token(1))
        @test TOML.parsefile(file) == token(1)
        @test readdir(dirname(file)) == ["auth.toml"] # no temporary file left behind
        PkgAuthentication.write_token_file(file, token(2))
        @test TOML.parsefile(file) == token(2)
        @test readdir(dirname(file)) == ["auth.toml"]
        if Sys.isunix()
            @test mode(file) == 0o600
            @test mode(dirname(file)) == 0o700
            # The depot and servers/ may be shared: they keep the umask.
            @test mode(depot) == mode(reference)
            @test mode(joinpath(depot, "servers")) == mode(reference)

            # A token file written loosely by another tool is tightened when read.
            chmod(file, 0o644)
            chmod(dirname(file), 0o755)
            PkgAuthentication.restrict_token_file(file)
            @test mode(file) == 0o600
            @test mode(dirname(file)) == 0o700
        end
    end
end

@testset "server directory created by another process" begin
    mktempdir() do root
        file = joinpath(root, "servers", "example.com", "auth.toml")
        mkpath(dirname(file))
        PkgAuthentication.write_token_file(file, token(1))
        @test TOML.parsefile(file) == token(1)
    end
end

@testset "legacy or JULIA_PKG_TOKEN_PATH location" begin
    mktempdir() do root
        shared = mkpath(joinpath(root, "shared"))
        Sys.isunix() && chmod(shared, 0o775)
        file = joinpath(shared, "token.toml")
        PkgAuthentication.write_token_file(file, token(1))
        @test TOML.parsefile(file) == token(1)
        PkgAuthentication.restrict_token_file(file)
        if Sys.isunix()
            @test mode(file) == 0o600
            @test mode(shared) == 0o775 # never tighten a directory we do not own
        end

        cd(shared) do
            PkgAuthentication.write_token_file("relative.toml", token(2))
        end
        @test TOML.parsefile(joinpath(shared, "relative.toml")) == token(2)
    end
end

if Sys.isunix()
    @testset "symlinked auth.toml is written through" begin
        mktempdir() do root
            target = joinpath(mkpath(joinpath(root, "secrets")), "juliahub.toml")
            write(target, "")
            link = joinpath(mkpath(joinpath(root, "depot", "servers", "example.com")), "auth.toml")
            symlink(target, link)
            PkgAuthentication.write_token_file(link, token(1))
            @test islink(link)
            @test TOML.parsefile(target) == token(1)
            @test mode(target) == 0o600
            @test mode(dirname(target)) == mode(joinpath(root, "depot"))
        end
    end
end
