{
  src,
  tests,
  nixpkgs ? builtins.getFlake "github:nixos/nixpkgs/04906337b6d53e8bb0eaf0470ae9f070a4d4eb55",
  system ? "x86_64-linux",
}:
let
  pkgs = nixpkgs.legacyPackages.${system};
  swiftPackages = pkgs.swiftPackages;
  localDependencies = {
    swift-foundation = swiftPackages.swift-foundation.src;
    swift-foundation-icu = swiftPackages.swift-foundation-icu.src;
    swift-syntax = swiftPackages.swift-syntax.src;
    swift-collections = swiftPackages.swift-collections.src;
  };
in
pkgs.stdenv.mkDerivation {
  name = "swift-corelibs-foundation-tests";
  src = builtins.path {
    path = src;
    name = "swift-corelibs-foundation";
    filter = path: type: !(builtins.elem (baseNameOf path) [ ".git" ".build" ".worktrees" ]);
  };

  nativeBuildInputs = [
    swiftPackages.swift
    swiftPackages.swiftpm
    pkgs.pkg-config
    pkgs.openssl.bin
  ];

  buildInputs = [
    pkgs.curl
    pkgs.libxml2
    pkgs.openssl
  ];

  env = {
    DISPATCH_INCLUDE_PATH = "${swiftPackages.swift-corelibs-libdispatch.dev}/lib/swift";
    TESTS = tests;
  };

  dontConfigure = true;

  buildPhase = ''
    runHook preBuild
    export HOME=$TMPDIR TERM=dumb
    export SWIFTCI_USE_LOCAL_DEPS=$NIX_BUILD_TOP/dependencies
    mkdir -p $SWIFTCI_USE_LOCAL_DEPS
    ${pkgs.lib.concatStrings (
      pkgs.lib.mapAttrsToList (name: path: ''
        cp -r ${path} $SWIFTCI_USE_LOCAL_DEPS/${name}
      '') localDependencies
    )}
    chmod -R u+w $SWIFTCI_USE_LOCAL_DEPS
    swift build --build-tests -j $NIX_BUILD_CORES
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    mkdir -p $out
    swift test --skip-build --filter "$TESTS" 2>&1 | tee $out/tests.log
    runHook postInstall
  '';
}
