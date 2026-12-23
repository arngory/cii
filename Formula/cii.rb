class Cii < Formula
  desc "Complete information about the current IP address"
  homepage "https://github.com/arngory/cii"
  version "0.5.0"
  license "AGPL-3.0-only"

  on_macos do
    on_arm do
      url "https://github.com/arngory/cii/releases/download/v0.5.0/cii-darwin-arm64"
      sha256 "9858e9d8e879fe4ce2be4f7cc7e966219180728449491a6485d571a6ff230f15"
    end
    on_intel do
      url "https://github.com/arngory/cii/releases/download/v0.5.0/cii-darwin-amd64"
      sha256 "aa3e8284add981aa81d4c041d7afd35feb975168c5d9d1974cb6fa7df6e4d36e"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/arngory/cii/releases/download/v0.5.0/cii-linux-arm64"
      sha256 "c070c1618405f1ab4941910a90d9a3782cdcf50cbf232db3a716698bb18508b5"
    end
    on_intel do
      url "https://github.com/arngory/cii/releases/download/v0.5.0/cii-linux-amd64"
      sha256 "9138a9cdaffbbb175bd5fb6c668c17c02d7eb5da95635b298aa8b2adffa0abdd"
    end
  end

  def install
    bin.install Dir["cii-*"].first => "cii"
    generate_completions_from_executable(bin/"cii", "completion")
    (man1/"cii.1").write Utils.safe_popen_read(bin/"cii", "man")
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/cii version")
  end
end
