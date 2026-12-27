# frozen_string_literal: true

require "linzer/rack"
require "linzer/ml_dsa"
require "timeout"

RSpec.describe Rack::Auth::Signature do
  let(:code) { 0 }

  let(:app) do
    lambda do |env|
      [200, {"content-type" => "text/plain"}, ["Hello, World!"]]
    end
  end

  # let(:signature) { described_class.new(app) }

  def signature(app, *args, &block)
    Rack::Lint.new(Rack::Auth::Signature.new(app, *args, &block))
  end

  context "when used with default or no configuration" do
    it "responds with 401 to any request" do
      request = Rack::MockRequest.env_for
      response = signature(app).call(request)
      expect(response[code]).to eq(401)
    end
  end

  context "when configured to exclude a path" do
    it "skip any checks and allows the request" do
      request = Rack::MockRequest.env_for("/bar")
      response = signature(app, except: "/bar").call(request)
      expect(response[code]).to eq(200)
    end

    it "responds with 401 to requests to any other uri not excluded" do
      request = Rack::MockRequest.env_for
      response = signature(app, except: "/bar").call(request)
      expect(response[code]).to eq(401)
    end
  end

  context "when configured to exclude one or more paths" do
    it "responds with 401 to requests to any other uri not excluded" do
      request = Rack::MockRequest.env_for
      response = signature(app, except: %w[/foo /bar]).call(request)
      expect(response[code]).to eq(401)
    end
  end

  context "when requests with invalid or missing signature are received" do
    let(:settings) { {except: "/login"} }

    it "rejects requests with no signature headers" do
      request = Rack::MockRequest.env_for("/protected")
      response = signature(app, **settings).call(request)
      expect(response[code]).to eq(401)
    end

    it "rejects requests with unparseable signature headers" do
      request = Rack::MockRequest.env_for("/protected")
      request["HTTP_SIGNATURE"]       = "..."
      request["HTTP_SIGNATURE_INPUT"] = "..."
      response = signature(app, **settings).call(request)
      expect(response[code]).to eq(401)
    end

    it "rejects requests with incomplete signature headers" do
      request = Rack::MockRequest.env_for("/protected")
      request["HTTP_SIGNATURE"]       = "sig1=\"foobar\""
      request["HTTP_SIGNATURE_INPUT"] = "sig1=()"
      response = signature(app, **settings).call(request)
      expect(response[code]).to eq(401)
    end

    it "rejects requests with signature headers with invalid parameters" do
      request = Rack::MockRequest.env_for("/protected")
      request["HTTP_SIGNATURE"]       = "sig2=\"foobar\""
      request["HTTP_SIGNATURE_INPUT"] = "sig2=();created=\"example\""
      response = signature(app, **settings).call(request)
      expect(response[code]).to eq(401)
    end

    it "rejects requests with signature headers with incomplete parameters" do
      settings = {except: "/bar", signatures: {keyid_required: true}}
      request = Rack::MockRequest.env_for("/protected")
      created = Time.now.utc.to_i - 15
      request["HTTP_SIGNATURE"]       = "sig2=\"foobar\""
      request["HTTP_SIGNATURE_INPUT"] = "sig2=();created=#{created}"
      response = signature(app, **settings).call(request)
      expect(response[code]).to eq(401)
    end

    it "rejects requests with signature headers with incomplete components" do
      request = Rack::MockRequest.env_for("/protected")
      created = Time.now.utc.to_i - 15
      request["HTTP_SIGNATURE"]       = "sig2=\"foobar\""
      request["HTTP_SIGNATURE_INPUT"] = "sig2=(\"@method\");created=#{created}"
      response = signature(app, **settings).call(request)
      expect(response[code]).to eq(401)
    end

    it "rejects requests with signature headers with invalid signature" do
      request = Rack::MockRequest.env_for("/protected")
      components = '"date" "@authority" "@request-target" "@method" "x-foo"'
      created = Time.now.utc.to_i - 67
      params = "created=#{created};keyid=\"mykey\""
      request["HTTP_SIGNATURE"]       = "sig2=\"foobar\""
      request["HTTP_SIGNATURE_INPUT"] = "sig2=(#{components});#{params}"
      response = signature(app, **settings).call(request)
      expect(response[code]).to eq(401)
    end

    it "rejects requests with signature headers with unknown keyid" do
      request = Rack::MockRequest.env_for("/protected")
      components = '"date" "@authority" "@request-target" "@method" "x-foo"'
      created = Time.now.utc.to_i - 67
      params = "created=#{created};keyid=\"unknown\""
      request["HTTP_SIGNATURE"]       = "sig2=\"foobar\""
      request["HTTP_SIGNATURE_INPUT"] = "sig2=(#{components});#{params}"
      response = signature(app, **settings).call(request)
      expect(response[code]).to eq(401)
    end

    it "rejects requests with signature with no keyid and no default key set" do
      request = Rack::MockRequest.env_for("/protected")
      components = '"date" "@authority" "@request-target" "@method" "x-foo"'
      created = Time.now.utc.to_i - 67
      params = "created=#{created}"
      request["HTTP_SIGNATURE"]       = "sig2=\"foobar\""
      request["HTTP_SIGNATURE_INPUT"] = "sig2=(#{components});#{params}"
      response = signature(app, **settings).call(request)
      expect(response[code]).to eq(401)
    end

    it "rejects requests with expired signature" do
      settings[:signatures] = {expires_required: true}
      request = Rack::MockRequest.env_for("/protected")
      components = '"@authority" "@request-target" "@method"'
      created = Time.now.utc.to_i - 240
      expired = Time.now.utc.to_i - 120
      params = "created=#{created};expires=#{expired}"
      request["HTTP_SIGNATURE"]       = "sig2=\"foobar\""
      request["HTTP_SIGNATURE_INPUT"] = "sig2=(#{components});#{params}"
      response = signature(app, **settings).call(request)
      expect(response[code]).to eq(401)
    end

    it "rejects requests with missing expiration field in signature" do
      settings[:signatures] = {expires_required: true}
      request = Rack::MockRequest.env_for("/protected")
      components = '"@authority" "@request-target" "@method"'
      created = Time.now.utc.to_i - 48
      params = "created=#{created}"
      request["HTTP_SIGNATURE"]       = "sig2=\"foobar\""
      request["HTTP_SIGNATURE_INPUT"] = "sig2=(#{components});#{params}"
      response = signature(app, **settings).call(request)
      expect(response[code]).to eq(401)
    end

    it "rejects requests referencing a key that cannot be found" do
      keyid = "key_notfound"
      settings[:signatures] = {covered_components: %w[@method @request-target @authority]}
      settings[:keys] = {keyid.to_sym => {path: "/does/not/exist", alg: "ecdsa-p256-sha256"}}
      request = Rack::MockRequest.env_for("/protected")
      components = '"@authority" "@request-target" "@method"'
      created = Time.now.utc.to_i - 28
      params = "created=#{created};keyid=\"#{keyid}\""
      request["HTTP_SIGNATURE"]       = "sig2=\"foobar\""
      request["HTTP_SIGNATURE_INPUT"] = "sig2=(#{components});#{params}"
      response = signature(app, **settings).call(request)
      expect(response[code]).to eq(401)
    end

    it "rejects requests with signature with unknown/unsupported algorithm" do
      keyid = "mykey"
      settings[:keys] = {keyid.to_sym => {material: "..."}}
      request = Rack::MockRequest.env_for("/protected")
      components = '"date" "@authority" "@request-target" "@method" "x-foo"'
      created = Time.now.utc.to_i - 67
      params = "created=#{created};keyid=\"#{keyid}\";alg=\"unsupported\""
      request["HTTP_SIGNATURE"]       = "sig2=\"foobar\""
      request["HTTP_SIGNATURE_INPUT"] = "sig2=(#{components});#{params}"
      response = signature(app, **settings).call(request)
      expect(response[code]).to eq(401)
    end

    context "requests with multiple signatures" do
      let(:signature_input) { 'sig1=("@method" "@authority" "@path" "content-digest" "content-type" "content-length");created=1618884475;keyid="test-key-ecc-p256", proxy_sig=("@method" "@authority" "@path" "content-digest" "content-type" "content-length" "forwarded");created=1618884480;keyid="test-key-rsa";alg="rsa-v1_5-sha256";expires=1618884540' }
      let(:signatures) { "sig1=:X5spyd6CFnAG5QnDyHfqoSNICd+BUP4LYMz2Q0JXlb//4Ijpzp+kve2w4NIyqeAuM7jTDX+sNalzA8ESSaHD3A==:, proxy_sig=:S6ZzPXSdAMOPjN/6KXfXWNO/f7V6cHm7BXYUh3YD/fRad4BCaRZxP+JH+8XY1I6+8Cy+CM5g92iHgxtRPz+MjniOaYmdkDcnL9cCpXJleXsOckpURl49GwiyUpZ10KHgOEe11sx3G2gxI8S0jnxQB+Pu68U9vVcasqOWAEObtNKKZd8tSFu7LB5YAv0RAGhB8tmpv7sFnIm9y+7X5kXQfi8NMaZaA8i2ZHwpBdg7a6CMfwnnrtflzvZdXAsD3LH2TwevU+/PBPv0B6NMNk93wUs/vfJvye+YuI87HU38lZHowtznbLVdp770I6VHR6WfgS9ddzirrswsE1w5o0LV/g==:" }

      it "rejects requests with multiple signatures if none is selected" do
        keyid = "test-key-ecc-p256"
        settings[:keys] = {keyid.to_sym => {material: "..."}}
        request = Rack::MockRequest.env_for("/protected")
        request["HTTP_SIGNATURE_INPUT"] = signature_input
        request["HTTP_SIGNATURE"] = signatures
        response = signature(app, **settings).call(request)
        expect(response[code]).to eq(401)
      end

      context "when a label is selected" do
        it "processes the signature with the selected label" do
          keyid = "test-key-ecc-p256"
          settings[:keys] = {keyid.to_sym => {material: "..."}}
          settings[:signatures] = {default_label: "sig1"}
          request = Rack::MockRequest.env_for("/protected")
          request["HTTP_SIGNATURE_INPUT"] = signature_input
          request["HTTP_SIGNATURE"] = signatures
          response = signature(app, **settings).call(request)
          # as no valid key was passed, request is rejected
          expect(response[code]).to eq(401)
        end
      end
    end
  end

  context "when request with a valid signature is received" do
    let(:headers) {
      {
        "date"    => Time.now.utc.to_s,
        "x-field" => "value",
        "host"    => "example.org:80"
      }
    }
    let(:settings) { {except: "/login", keys: {}} }
    let(:keyid)    { "mykey" }
    let(:fields)   { %w[@method @request-target @authority date x-field]  }
    let(:request)  { Linzer::Test::RackHelper.new_request(:post, "/protected", {}, headers) }
    let(:message)  { Linzer::Message.new(request) }

    it "allows the request to proceed [ed25519]" do
      key = Linzer.generate_ed25519_key(keyid)
      pubkey = key.material.public_to_pem
      settings[:keys][keyid.to_sym] = {alg: "ed25519", material: pubkey}

      signature = Linzer.sign(key, message, fields)
      env = Rack::MockRequest.env_for.merge(request.env)
      env.delete("rack.input")

      env["HTTP_SIGNATURE"]       = signature.to_h["signature"]
      env["HTTP_SIGNATURE_INPUT"] = signature.to_h["signature-input"]

      response = signature(app, **settings).call(env)
      expect(response[code]).to eq(200)
    end

    it "allows the request to proceed [hmac-sha256]" do
      key = Linzer.generate_hmac_sha256_key(keyid)
      settings[:keys][keyid.to_sym] = {alg: "hmac-sha256", material: key.material}

      signature = Linzer.sign(key, message, fields)
      env = Rack::MockRequest.env_for.merge(request.env)
      env.delete("rack.input")

      env["HTTP_SIGNATURE"]       = signature.to_h["signature"]
      env["HTTP_SIGNATURE_INPUT"] = signature.to_h["signature-input"]

      response = signature(app, **settings).call(env)
      expect(response[code]).to eq(200)
    end

    it "allows the request to proceed [rsa-pss-sha512]",
      skip: RUBY_VERSION < "3.1" && "Not supported on Ruby 3.0" do
      key = Linzer.generate_rsa_pss_sha512_key(2048, keyid)
      pubkey = key.material.public_to_pem
      settings[:keys][keyid.to_sym] = {alg: "rsa-pss-sha512", material: pubkey}

      signature = Linzer.sign(key, message, fields)
      env = Rack::MockRequest.env_for.merge(request.env)
      env.delete("rack.input")

      env["HTTP_SIGNATURE"]       = signature.to_h["signature"]
      env["HTTP_SIGNATURE_INPUT"] = signature.to_h["signature-input"]

      response = signature(app, **settings).call(env)
      expect(response[code]).to eq(200)
    end

    it "allows the request to proceed [ecdsa-p256-sha256]" do
      key = Linzer.generate_ecdsa_p256_sha256_key(keyid)
      pubkey = key.material.public_to_pem
      settings[:keys][keyid.to_sym] = {alg: "ecdsa-p256-sha256", material: pubkey}

      signature = Linzer.sign(key, message, fields)
      env = Rack::MockRequest.env_for.merge(request.env)
      env.delete("rack.input")

      env["HTTP_SIGNATURE"]       = signature.to_h["signature"]
      env["HTTP_SIGNATURE_INPUT"] = signature.to_h["signature-input"]

      response = signature(app, **settings).call(env)
      expect(response[code]).to eq(200)
    end

    it "allows the request to proceed [ecdsa-p384-sha384]" do
      key = Linzer.generate_ecdsa_p384_sha384_key(keyid)
      pubkey = key.material.public_to_pem
      settings[:keys][keyid.to_sym] = {alg: "ecdsa-p384-sha384", material: pubkey}

      signature = Linzer.sign(key, message, fields)
      env = Rack::MockRequest.env_for.merge(request.env)
      env.delete("rack.input")

      env["HTTP_SIGNATURE"]       = signature.to_h["signature"]
      env["HTTP_SIGNATURE_INPUT"] = signature.to_h["signature-input"]

      response = signature(app, **settings).call(env)
      expect(response[code]).to eq(200)
    end

    %w[44 65 87].each do |n|
      it "allows the request to proceed [ml-dsa-#{n}]" do
        key = Linzer.public_send("generate_ml_dsa_#{n}_key", keyid)
        # Raw bytes work as `material` regardless of which backend :auto
        # picked, new_ml_dsa_*_key sniffs the format either way, so
        # this doesn't need to special-case OpenSSLKey vs GemKey.
        raw_public =
          (key.backend == :openssl) ? Linzer::MLDSA::OpenSSLKey.unwrap_raw_public_key(key.material) : key.material.public_key.to_bytes
        settings[:keys][keyid.to_sym] = {alg: "ml-dsa-#{n}", material: raw_public}

        signature = Linzer.sign(key, message, fields)
        env = Rack::MockRequest.env_for.merge(request.env)
        env.delete("rack.input")

        env["HTTP_SIGNATURE"]       = signature.to_h["signature"]
        env["HTTP_SIGNATURE_INPUT"] = signature.to_h["signature-input"]

        response = signature(app, **settings).call(env)
        expect(response[code]).to eq(200)
      end
    end

    context "when signature checks are customized" do
      it "allows the request to proceed if checks succeed" do
        key = Linzer.generate_ecdsa_p384_sha384_key(keyid)
        pubkey = key.material.public_to_pem
        settings[:keys][keyid.to_sym] = {alg: "ecdsa-p384-sha384", material: pubkey}

        signature = Linzer.sign(key, message, fields, tag: "myapp")
        env = Rack::MockRequest.env_for.merge(request.env)
        env.delete("rack.input")

        env["HTTP_SIGNATURE"]       = signature.to_h["signature"]
        env["HTTP_SIGNATURE_INPUT"] = signature.to_h["signature-input"]

        middleware = signature(app, **settings) do
          def extra_checks?
            params["tag"] == "myapp" && params["alg"] != "rsa-pss-sha512]"
          end

          def acceptable?
            has_required_params? && has_required_components? && extra_checks?
          end
        end
        response = middleware.call(env)
        expect(response[code]).to eq(200)
      end

      it "rejects the request if checks do not pass" do
        key = Linzer.generate_hmac_sha256_key(keyid)
        settings[:keys][keyid.to_sym] = {alg: "hmac-sha256", material: key.material}

        signature = Linzer.sign(key, message, fields, tag: "myapp2")
        env = Rack::MockRequest.env_for.merge(request.env)
        env.delete("rack.input")

        env["HTTP_SIGNATURE"]       = signature.to_h["signature"]
        env["HTTP_SIGNATURE_INPUT"] = signature.to_h["signature-input"]

        middleware = signature(app, **settings) do
          def extra_checks?
            params["tag"] == "myapp2" && params.key?("nonce")
          end

          def acceptable?
            has_required_params? && has_required_components? && extra_checks?
          end
        end
        response = middleware.call(env)
        expect(response[code]).to eq(401)
      end
    end
  end

  context "when the signature has an alg parameter" do
    let(:keyid)   { "foo" }
    let(:fields)  { %w[@method @request-target @authority date] }
    let(:log)     { StringIO.new }
    let(:request) do
      Rack::MockRequest.env_for("/protected",
        "HTTP_DATE" => Time.now.httpdate, "rack.logger" => Logger.new(log))
    end

    let(:alg_mismatch)      { "Signature algorithm does not match the algorithm configured for the key" }
    let(:hmac_unconfigured) { "Symmetric algorithms must be set in the key configuration" }
    let(:alg_unknown)       { "Unsupported or unknown signature algorithm" }

    def call_with(key, key_config, alg: nil, **settings)
      message = Linzer::Message.new(Rack::Request.new(request.dup))
      signed  = Linzer.sign(key, message, fields, {alg: alg}.compact).to_h
      env     = request.merge(
        "HTTP_SIGNATURE"       => signed["signature"],
        "HTTP_SIGNATURE_INPUT" => signed["signature-input"]
      )
      signature(app, {keys: {keyid.to_sym => key_config}}.merge(settings)).call(env)[code]
    end

    public_keys = {
      "ed25519"           => -> { Linzer.generate_ed25519_key.material.public_to_pem },
      "ecdsa-p256-sha256" => -> { Linzer.generate_ecdsa_p256_sha256_key.material.public_to_pem },
      "ecdsa-p384-sha384" => -> { Linzer.generate_ecdsa_p384_sha384_key.material.public_to_pem },
      "rsa-pss-sha512"    => -> { OpenSSL::PKey::RSA.new(2048).public_to_pem },
      "rsa-v1_5-sha256"   => -> { OpenSSL::PKey::RSA.new(2048).public_to_pem }
    }
    # Raw bytes, because only the OpenSSL backend can export a PEM.
    %w[44 65 87].each do |n|
      public_keys["ml-dsa-#{n}"] = -> do
        key = Linzer.public_send("generate_ml_dsa_#{n}_key")
        (key.backend == :openssl) ? Linzer::MLDSA::OpenSSLKey.unwrap_raw_public_key(key.material) : key.material.public_key.to_bytes
      end
    end

    public_keys.each do |alg, generate|
      it "rejects an HMAC made with the public key [#{alg}]" do
        pubkey = generate.call
        forged = Linzer.new_hmac_sha256_key(pubkey, keyid)
        config = {alg: alg, material: pubkey}
        expect(call_with(forged, config, alg: "hmac-sha256")).to eq(401)
        expect(log.string).to include(alg_mismatch)
      end
    end

    it "rejects an HMAC made with the public key of the default key" do
      pubkey = public_keys["ed25519"].call
      forged = Linzer.new_hmac_sha256_key(pubkey, "other")
      status = call_with(forged, {}, alg: "hmac-sha256", keys: {},
        default_key: {alg: "ed25519", material: pubkey})
      expect(status).to eq(401)
      expect(log.string).to include(alg_mismatch)
    end

    it "rejects an HMAC if the key has no configured algorithm" do
      pubkey = public_keys["ed25519"].call
      forged = Linzer.new_hmac_sha256_key(pubkey, keyid)
      expect(call_with(forged, {material: pubkey}, alg: "hmac-sha256")).to eq(401)
      expect(log.string).to include(hmac_unconfigured)
    end

    it "rejects a valid signature that names another algorithm" do
      key    = Linzer.generate_ed25519_key(keyid)
      config = {alg: "ed25519", material: key.material.public_to_pem}
      expect(call_with(key, config, alg: "rsa-pss-sha512")).to eq(401)
      expect(log.string).to include(alg_mismatch)
    end

    it "rejects an RSA v1.5 signature for a key configured for RSA-PSS",
      skip: ((RUBY_VERSION < "3.1") ? "RSA is not supported on Ruby 3.0" : false) do
      rsa    = OpenSSL::PKey::RSA.new(2048)
      key    = Linzer.new_rsa_v1_5_sha256_key(rsa.to_pem, keyid)
      config = {alg: "rsa-pss-sha512", material: rsa.public_to_pem}
      expect(call_with(key, config, alg: "rsa-v1_5-sha256")).to eq(401)
      expect(log.string).to include(alg_mismatch)
    end

    it "rejects the request if neither the key nor the signature has an algorithm" do
      key    = Linzer.generate_ed25519_key(keyid)
      config = {material: key.material.public_to_pem}
      expect(call_with(key, config)).to eq(401)
      expect(log.string).to include(alg_unknown)
    end

    it "allows the request if it matches the configured algorithm" do
      key    = Linzer.generate_ed25519_key(keyid)
      config = {alg: "ed25519", material: key.material.public_to_pem}
      expect(call_with(key, config, alg: "ed25519")).to eq(200)
    end

    it "allows the request if the configured algorithm is a symbol" do
      key    = Linzer.generate_ed25519_key(keyid)
      config = {alg: :ed25519, material: key.material.public_to_pem}
      expect(call_with(key, config)).to eq(200)
      expect(call_with(key, config, alg: "ed25519")).to eq(200)
    end

    it "allows the request if the key is configured for HMAC" do
      key    = Linzer.generate_hmac_sha256_key(keyid)
      config = {alg: "hmac-sha256", material: key.material}
      expect(call_with(key, config, alg: "hmac-sha256")).to eq(200)
    end

    it "uses an asymmetric algorithm if the key has none configured" do
      key    = Linzer.generate_ed25519_key(keyid)
      config = {material: key.material.public_to_pem}
      expect(call_with(key, config, alg: "ed25519")).to eq(200)
    end
  end

  context "when the signature covers a query parameter" do
    let(:keyid)  { "foo" }
    let(:key)    { Linzer.generate_ed25519_key(keyid) }
    let(:fields) { ["@method", "@path", '"@query-param";name="amount"'] }

    def post(query, form = "")
      Rack::MockRequest.env_for("/pay?#{query}",
        :method => "POST", :input => form,
        "CONTENT_TYPE" => "application/x-www-form-urlencoded")
    end

    def status_for(env, signed_query: "amount=10")
      message = Linzer::Message.new(Rack::Request.new(post(signed_query)))
      signed  = Linzer.sign(key, message, fields).to_h
      env     = env.merge(
        "HTTP_SIGNATURE"       => signed["signature"],
        "HTTP_SIGNATURE_INPUT" => signed["signature-input"]
      )
      settings = {
        keys:       {keyid.to_sym => {alg: "ed25519", material: key.material.public_to_pem}},
        signatures: {covered_components: Linzer::FieldId.serialize_components(fields)}
      }
      signature(app, settings).call(env)[code]
    end

    it "allows the request if the query is the signed one" do
      expect(status_for(post("amount=10"))).to eq(200)
    end

    it "allows the request if it has other form fields" do
      expect(status_for(post("amount=10", "other=1"))).to eq(200)
    end

    it "rejects a form field that overrides the signed value" do
      expect(status_for(post("amount=10", "amount=9999"))).to eq(401)
    end

    it "rejects a different value in the query" do
      expect(status_for(post("amount=9999"))).to eq(401)
    end

    it "rejects a form field with the signed value" do
      expect(status_for(post("amount=9999", "amount=10"))).to eq(401)
      expect(status_for(post("other=1", "amount=10"))).to     eq(401)
    end

    it "rejects a parameter that occurs more than once" do
      expect(status_for(post("amount=9999&amount=10"))).to eq(401)
      expect(status_for(post("amount=10&amount=9999"))).to eq(401)
      expect(status_for(post("amount=10&%61mount=10"))).to eq(401)
    end

    it "never accepts a value other than the one the application gets" do
      # Rack 2 parses these as a second "amount" parameter, Rack 3 doesn't.
      ["amount=10&[amount]=9999", "amount=10;amount=9999"].each do |query|
        env   = post(query)
        value = Rack::Request.new(env.dup).GET["amount"]
        expect(status_for(env)).to eq((value == "10") ? 200 : 401)
      end
    end
  end

  context "when two requests overlap" do
    let(:key)     { Linzer.generate_ed25519_key("foo") }
    let(:forger)  { Linzer.generate_ed25519_key("foo") }
    let(:reached) { Queue.new }

    def signed_request(path, key)
      env    = Rack::MockRequest.env_for(path, "HTTP_DATE" => Time.now.httpdate)
      fields = %w[@method @request-target @authority date]
      signed = Linzer.sign(key, Linzer::Message.new(Rack::Request.new(env.dup)), fields).to_h
      env.merge(
        "HTTP_SIGNATURE"       => signed["signature"],
        "HTTP_SIGNATURE_INPUT" => signed["signature-input"]
      )
    end

    # Holds the first request after its signature was read, processes the
    # second one completely and then resumes the first one.
    def overlap(first, second)
      paused  = Queue.new
      resume  = Queue.new
      reached = self.reached
      app     = lambda do |env|
        reached << env["PATH_INFO"]
        [200, {"content-type" => "text/plain"}, []]
      end
      settings   = {keys: {foo: {alg: "ed25519", material: key.material.public_to_pem}}}
      middleware = signature(app, settings) do
        define_singleton_method(:acceptable?) do
          if request.path_info == first["PATH_INFO"]
            paused << :paused
            resume.pop
          end
          super()
        end
      end

      thread = Thread.new do
        middleware.call(first)[code]
      ensure
        paused << :finished
      end

      begin
        Timeout.timeout(5) do
          expect(paused.pop).to eq(:paused),
            "First request finished without reaching the overlap hook"

          second_status = middleware.call(second)[code]
          resume << true
          [thread.value, second_status]
        end
      ensure
        resume << true

        unless thread.join(1)
          thread.kill
          thread.join
        end
      end
    end

    it "fails if the first request finishes without reaching the overlap hook" do
      allow(self).to receive(:signature).and_return(app)
      first  = Rack::MockRequest.env_for("/first")
      second = Rack::MockRequest.env_for("/second")

      expect { overlap(first, second) }
        .to raise_error(RSpec::Expectations::ExpectationNotMetError,
          /First request finished without reaching the overlap hook/)
    end

    it "rejects a forged request while a valid one is processed" do
      statuses = overlap(signed_request("/forged", forger), signed_request("/valid", key))
      expect(statuses).to eq([401, 200])
      expect(reached.size).to eq(1)
      expect(reached.pop).to eq("/valid")
    end

    it "allows a valid request while a forged one is processed" do
      statuses = overlap(signed_request("/valid", key), signed_request("/forged", forger))
      expect(statuses).to eq([200, 401])
      expect(reached.size).to eq(1)
      expect(reached.pop).to eq("/valid")
    end
  end

  context "when a method of the configuration block sets an instance variable" do
    let(:log) { StringIO.new }

    def process(middleware, times: 2)
      statuses = Array.new(times) do
        env = Rack::MockRequest.env_for("/", "rack.logger" => Logger.new(log))
        middleware.call(env)[code]
      end
      expect(statuses).to all(eq(200))
      log.string.scan(/(@\w+) was set while processing a request/).flatten
    end

    it "warns once that a new variable is discarded" do
      middleware = signature(app) do
        def excluded?
          @nonces ||= []
          @nonces << "nonce"
          true
        end
      end
      expect(process(middleware)).to eq(["@nonces"])
    end

    it "warns once that a replaced value is discarded" do
      middleware = signature(app) do
        @nonces = []

        def excluded?
          @nonces |= ["nonce"]
          true
        end
      end
      expect(process(middleware)).to eq(["@nonces"])
    end

    it "keeps an object created in the block and doesn't warn" do
      nonces     = []
      middleware = signature(app) do
        @nonces = nonces

        def excluded?
          @nonces << "nonce"
          true
        end
      end
      expect(process(middleware)).to be_empty
      expect(nonces.size).to eq(2)
    end
  end

  context "when the signature covers many components" do
    let(:key)   { Linzer.generate_ed25519_key("foo") }
    let(:names) { Array.new(20) { |i| "a#{i}" } }

    def status_for(components)
      env = Rack::MockRequest.env_for(
        "/?#{names.map { |name| "#{name}=1" }.join("&")}", "HTTP_X_DICT" => names.join(", ")
      )
      signed = Linzer.sign(key, Linzer::Message.new(Rack::Request.new(env.dup)), components).to_h
      env    = env.merge(
        "HTTP_SIGNATURE"       => signed["signature"],
        "HTTP_SIGNATURE_INPUT" => signed["signature-input"]
      )
      settings = {
        keys:       {foo: {alg: "ed25519", material: key.material.public_to_pem}},
        signatures: {covered_components: Linzer::FieldId.serialize_components(components)}
      }
      middleware = signature(app, settings)
      yield if block_given?
      middleware.call(env)[code]
    end

    it "parses a dictionary field once" do
      status = status_for(names.map { |name| %("x-dict";key="#{name}") }) do
        expect(Linzer::HTTP::StructuredField).to receive(:parse_dictionary)
          .with(names.join(", ")).once.and_call_original
        allow(Linzer::HTTP::StructuredField).to receive(:parse_dictionary)
          .with(anything, field_name: "signature-input").and_call_original
      end
      expect(status).to eq(200)
    end

    it "parses the query once" do
      status = status_for(names.map { |name| %("@query-param";name="#{name}") }) do
        expect(URI).to receive(:decode_www_form).once.and_call_original
      end
      expect(status).to eq(200)
    end
  end
end
