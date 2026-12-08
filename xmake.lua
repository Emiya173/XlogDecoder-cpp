add_rules("mode.debug", "mode.release")
option("system_deps")
    set_default(false)
    set_showmenu(true)
    set_description("Use the toolchain's installed zstd and zlib")
option_end()

if not has_config("system_deps") then
    add_requires("zstd", "zlib")
end

target("xlog")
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
    end
