# frozen_string_literal: true

SimpleCov.command_name "test:integration"

require_relative "support/test_http_clients"

#
# https://blog.cloudflare.com/web-bot-auth/
# https://http-message-signatures-example.research.cloudflare.com
# https://datatracker.ietf.org/doc/draft-meunier-http-message-signatures-directory/
# https://github.com/thibmeu/http-message-signatures-directory
#
RSpec.describe "Signed requests against cloudflare example server", :integration do
  include Linzer::Test::HTTPClients

  before(:all) do
    require "linzer/http/signature_feature"
    require "linzer/jws"
  end

  let(:debug) { false }

  let(:expected_msg) do
    /You successfully authenticated as owning the test public key/
  end

  let(:url) do
    "https://http-message-signatures-example.research.cloudflare.com"
  end

  let(:headers) do
    repo_url = "https://github.com/nomadium/linzer"
    {"user-agent" => "Linzer/#{Linzer::VERSION} (+#{repo_url})"}
  end

  # The profile adds Signature-Agent in its dictionary form
  # (draft-ietf-webbotauth-httpsig-protocol) and covers it, so each client
  # below must send a header it didn't set itself (see linzer#37).
  let(:profile) { Linzer::Signature::Profile.web_bot_auth(agent: url) }
  let(:components) { %w[@authority] }

  # Test JWS key defined in Appendix B.1.4 of RFC 9421.
  let(:test_jws_key_ed25519) do
    jwk = Linzer::RFC9421::Examples.test_key_ed25519_jwk_format
    Linzer::JWS.jwk_import(JWT::JWK.import(jwk))
  end

  let(:other_key) { Linzer.generate_jws_key(algorithm: "EdDSA") }

  def http_gem_client(key)
    http_signature_opts = {
      key: key,
      covered_components: components,
      profile:            profile
    }

    HTTP.use(http_signature: http_signature_opts)
  end

  def faraday_client(key)
    require "linzer/faraday"

    Faraday.new do |b|
      b.request :http_signature, key: key,
                                 components: components,
                                 profile: profile
    end
  end

  context "main website" do
    let(:uri) { URI(url) }

    context "using Linzer::HTTP client" do
      it "authenticates successfully when using key defined in Appendix B.1.4" do
        response = linzer_http_get(uri, test_jws_key_ed25519, profile: profile, components: components)

        expect(response.code).to eq("200")
        expect(response.body).to match expected_msg
      end

      it "does not authenticate request when an unknown key is used" do
        response = linzer_http_get(uri, other_key, profile: profile, components: components)

        expect(response.body).to_not match expected_msg
      end
    end

    context "with http gem client" do
      it "authenticates successfully when using key defined in Appendix B.1.4" do
        response =
          http_gem_client(test_jws_key_ed25519)
            .headers(headers)
            .get(url)

        expect(response.code).to      eq(200)
        expect(response.body.to_s).to match expected_msg
      end

      it "does not authenticate request when an unknown key is used" do
        response =
          http_gem_client(other_key)
            .headers(headers)
            .get(url)

        expect(response.body.to_s).to_not match expected_msg
      end
    end

    context "with faraday client" do
      it "authenticates successfully when using key defined in Appendix B.1.4" do
        response =
          faraday_client(test_jws_key_ed25519)
            .get(url,
                 nil,      # params
                 headers)

        expect(response.status).to    eq(200)
        expect(response.body.to_s).to match expected_msg
      end

      it "does not authenticate request when an unknown key is used" do
        response =
          faraday_client(other_key)
            .get(url,
                 nil,      # params
                 headers)

        expect(response.body.to_s).to_not match expected_msg
      end
    end
  end
end
