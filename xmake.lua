add_rules("mode.debug", "mode.release")
option("system_deps")
    set_default(false)
    set_showmenu(true)
    set_description("Use the toolchain's installed zstd and zlib")
option_end()

if not has_config("system_deps") then
    add_requires("zstd", "zlib")
end

-- Only the headers are needed, including when cross-compiling with a musl SDK.
package("stdexec")
    set_kind("library", {headeronly = true})
    set_license("Apache-2.0 WITH LLVM-exception")
    add_urls("https://codeload.github.com/NVIDIA/stdexec/tar.gz/e8c349f3f3425b9341306bc56615fc5279a15cf4", {filename = "stdexec-$(version).tar.gz"})
    add_versions("2026.07.06", "b497a9ddbf3dd81633b64297af8f2e84b40022c7d229a23c9b9653fa86bca628")
    on_install(function (package)
        os.cp("include", package:installdir())
    end)
package_end()
add_requires("stdexec 2026.07.06", {system = false})

target("xlog")
    add_packages("stdexec")
    set_kind("binary")
    set_languages("c99", "c++26")
    add_includedirs("src/include", "micro-ecc")
    add_files("src/*.cpp", "micro-ecc/uECC.c")
    if has_config("system_deps") then
        add_syslinks("zstd", "z")
    else
        add_packages("zstd", "zlib")
    end
    if is_plat("linux", "cross") then
        add_syslinks("pthread")
    elseif is_plat("mingw") then
        add_syslinks("stdc++exp", "advapi32")
    end
