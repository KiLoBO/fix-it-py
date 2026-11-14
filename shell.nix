{ pkgs ? import <nixpkgs> { } }:

let
  qtLibs = with pkgs; [
    stdenv.cc.cc.lib
    libxkbcommon
    libGL
    zstd
    krb5
    brotli
    zlib
    libX11
    glib
    freetype
    fontconfig
    dbus
    wayland
    libxcb

    xorg.xcbutil
    xorg.xcbutilcursor
    xorg.xcbutilwm
    xorg.xcbutilimage
    xorg.xcbutilkeysyms
    xorg.xcbutilrenderutil
    xorg.libSM
    xorg.libICE
  ];
in
pkgs.mkShell {
  packages = [ pkgs.uv pkgs.python313 ];
  LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath qtLibs;

  # Keep the system's Qt plugins/QML out of PySide6's bundled Qt
  shellHook = ''
    unset QT_PLUGIN_PATH QML2_IMPORT_PATH QML_IMPORT_PATH QT_QPA_PLATFORM_PLUGIN_PATH
  '';
}
