require 'net/smtp'
require 'test/unit'
require 'timeout'

unless defined?(OpenSSL::VERSION)
  warn "#{__FILE__}: openssl library not loaded; skipping"
  return
end

module Net
  class TestSSLContext < Test::Unit::TestCase
    # SERVER_CERT's subject has CN=localhost
    CA_FILE = File.expand_path("../fixtures/cacert.pem", __dir__)
    SERVER_KEY = File.expand_path("../fixtures/server.key", __dir__)
    SERVER_CERT = File.expand_path("../fixtures/server.crt", __dir__)

    class MySMTP < SMTP
      attr_reader :__ssl_context, :__ssl_socket

      def initialize(socket, **kw)
        @fake_socket = socket
        super("localhost", **kw)
      end

      def tcp_socket(*)
        @fake_socket
      end

      def ssl_socket(socket, context)
        @__ssl_context = context
        @__ssl_socket = super
      end
    end

    def teardown
      @server_thread&.exit&.join(5)
    ensure
      @server_socket&.close
      @client_socket&.close
    end

    private def default_ssl_context
      store = OpenSSL::X509::Store.new
      store.add_file(CA_FILE)
      SMTP.default_ssl_context(cert_store: store)
    end

    private def default_server_context
      ctx = OpenSSL::SSL::SSLContext.new
      ctx.add_certificate(
        OpenSSL::X509::Certificate.new(File.read(SERVER_CERT)),
        OpenSSL::PKey.read(File.read(SERVER_KEY)),
        [OpenSSL::X509::Certificate.new(File.read(CA_FILE))])
      ctx
    end

    private def wrap_ssl_socket(sock, context)
      sock = OpenSSL::SSL::SSLSocket.new(sock, context || default_server_context)
      sock.sync_close = true
      sock.accept
    rescue OpenSSL::SSL::SSLError, SystemCallError
      # The client must be raising SSLError, too
    end

    private def socket_pair
      Object.const_defined?(:UNIXSocket) ?
        UNIXSocket.pair : Socket.pair(:INET, :STREAM, 0)
    end

    def start_smtpd_starttls(context = nil)
      @server_socket, @client_socket = socket_pair
      @server_thread = Thread.new(@server_socket) do |s|
        s.puts "220 fakeserver\r\n"
        while cmd = s.gets&.chomp
          case cmd
          when /\AEHLO /
            s.puts "250-fakeserver\r\n"
            s.puts "250-STARTTLS\r\n"
            s.puts "250 8BITMIME\r\n"
          when /\ARSET/
            s.puts "250 OK\r\n"
          when /\ASTARTTLS/
            s.puts "220 2.0.0 Ready to start TLS\r\n"
            s = wrap_ssl_socket(s, context) or break
          else
            raise "unsupported command: #{cmd}"
          end
        end
      end
      @client_socket
    end

    def start_smtpd_smtps(context = nil)
      @server_socket, @client_socket = socket_pair
      @server_thread = Thread.new(@server_socket) do |s|
        s = wrap_ssl_socket(s, context) or next
        s.puts "220 fakeserver\r\n"
        while cmd = s.gets&.chomp
          case cmd
          when /\AEHLO /
            s.puts "250-fakeserver\r\n"
            s.puts "250 8BITMIME\r\n"
          when /\ARSET/
            s.puts "250 OK\r\n"
          else
            raise "unsupported command: #{cmd}"
          end
        end
      end
      @client_socket
    end

    private def pqc_certificate(name, key, ca_key, ca = nil)
      cert = OpenSSL::X509::Certificate.new
      cert.version = 2
      cert.serial = ca ? 2 : 1
      cert.subject = OpenSSL::X509::Name.parse("/CN=#{name}")
      cert.issuer = ca ? ca.subject : cert.subject
      cert.public_key = key
      cert.not_before = Time.now - 60
      cert.not_after = Time.now + 3600
      ef = OpenSSL::X509::ExtensionFactory.new(ca || cert, cert)
      if ca
        cert.add_extension(ef.create_extension("subjectAltName", "DNS:localhost"))
      else
        cert.add_extension(ef.create_extension("basicConstraints", "CA:TRUE", true))
        cert.add_extension(ef.create_extension("keyUsage", "keyCertSign,cRLSign", true))
      end
      cert.sign(ca_key, nil)
      cert
    end

    private def pqc_contexts
      server = OpenSSL::SSL::SSLContext.new
      unless OpenSSL::SSL::SSLSocket.method_defined?(:group) &&
             OpenSSL::SSL::SSLSocket.method_defined?(:peer_sigalg) &&
             server.respond_to?(:groups=) && server.respond_to?(:sigalgs=)
        omit "OpenSSL does not support TLS group and signature algorithm APIs"
      end
      begin
        server.groups = "X25519MLKEM768"
        server.sigalgs = "mldsa65"
        ca_key = OpenSSL::PKey.generate_key("ML-DSA-65")
      rescue OpenSSL::SSL::SSLError, OpenSSL::PKey::PKeyError => e
        omit "X25519MLKEM768 or ML-DSA-65 unavailable: #{e.message}"
      end
      ca = pqc_certificate("SMTP Test CA", ca_key, ca_key)
      server.key = OpenSSL::PKey.generate_key("ML-DSA-65")
      server.cert = pqc_certificate("localhost", server.key, ca_key, ca)
      store = OpenSSL::X509::Store.new
      store.add_cert(ca)
      check_pqc_support(server, store)
      [server, SMTP.default_ssl_context(cert_store: store)]
    end

    # System crypto policy may exclude these algorithms from the client defaults.
    # Check OpenSSL separately so SMTP failures cannot turn into omissions.
    private def check_pqc_support(context, store)
      client_context = OpenSSL::SSL::SSLContext.new
      client_context.set_params(cert_store: store)
      left, right = socket_pair
      server = OpenSSL::SSL::SSLSocket.new(left, context)
      client = OpenSSL::SSL::SSLSocket.new(right, client_context)
      client.hostname = "localhost"
      Timeout.timeout(5) do
        connected = accepted = false
        until connected && accepted
          connected ||= client.connect_nonblock(exception: false) == client
          accepted ||= server.accept_nonblock(exception: false) == server
        end
      rescue OpenSSL::SSL::SSLError => e
        raise unless /no (?:suitable|shared) (?:key share|signature algorithm|cipher)/i.match?(e.message)
        omit "OpenSSL cannot negotiate ML-KEM and ML-DSA: #{e.message}"
      end
    ensure
      left&.close
      right&.close
    end

    private def assert_pqc_connection(smtp)
      smtp.open_timeout = smtp.read_timeout = 5
      smtp.start
      assert_equal(true, smtp.rset.success?)
      ssl = smtp.__ssl_socket
      assert_equal(OpenSSL::SSL::VERIFY_PEER, smtp.__ssl_context.verify_mode)
      assert_equal(true, smtp.__ssl_context.verify_hostname)
      assert_equal("localhost", ssl.hostname)
      assert_equal(OpenSSL::X509::V_OK, ssl.verify_result)
      assert_equal("TLSv1.3", ssl.ssl_version)
      assert_equal("X25519MLKEM768", ssl.group)
      assert_equal("mldsa65", ssl.peer_sigalg)
    end

    def test_pqc_smtps
      server, client = pqc_contexts
      smtp = MySMTP.new(start_smtpd_smtps(server))
      smtp.enable_tls(client)
      assert_pqc_connection(smtp)
    end

    def test_pqc_starttls
      server, client = pqc_contexts
      smtp = MySMTP.new(start_smtpd_starttls(server))
      smtp.enable_starttls(client)
      assert_pqc_connection(smtp)
    end

    def test_default
      smtp = MySMTP.new(start_smtpd_starttls)
      assert_raise(OpenSSL::SSL::SSLError) { smtp.start }
      assert_equal(OpenSSL::X509::V_ERR_SELF_SIGNED_CERT_IN_CHAIN, smtp.__ssl_socket.verify_result)
      assert_equal(OpenSSL::SSL::VERIFY_PEER, smtp.__ssl_context.verify_mode)
    end

    def test_starttls_close_socket_on_verify_failure
      smtp = MySMTP.new(start_smtpd_starttls)
      assert_raise(OpenSSL::SSL::SSLError) { smtp.start }
      assert_equal(true, smtp.__ssl_socket.closed?)
    end

    def test_enable_tls
      smtp = MySMTP.new(start_smtpd_smtps)
      context = default_ssl_context
      smtp.enable_tls(context)
      smtp.start
      assert_equal(context, smtp.__ssl_context)
      assert_equal(true, smtp.rset.success?)
    end

    def test_enable_tls_before_disable_starttls
      smtp = MySMTP.new(start_smtpd_smtps)
      context = default_ssl_context
      smtp.enable_tls(context)
      smtp.disable_starttls
      smtp.start
      assert_equal(context, smtp.__ssl_context)
      assert_equal(true, smtp.rset.success?)
    end

    def test_enable_starttls
      smtp = MySMTP.new(start_smtpd_starttls)
      context = default_ssl_context
      smtp.enable_starttls(context)
      smtp.start
      assert_equal(context, smtp.__ssl_context)
      assert_equal(true, smtp.rset.success?)
    end

    def test_enable_starttls_before_disable_tls
      smtp = MySMTP.new(start_smtpd_starttls)
      context = default_ssl_context
      smtp.enable_starttls(context)
      smtp.disable_tls
      smtp.start
      assert_equal(context, smtp.__ssl_context)
      assert_equal(true, smtp.rset.success?)
    end

    def test_start_with_tls_verify_true
      smtp = MySMTP.new(start_smtpd_starttls, tls_verify: true)
      assert_raise(OpenSSL::SSL::SSLError) { smtp.start }
      assert_equal(OpenSSL::X509::V_ERR_SELF_SIGNED_CERT_IN_CHAIN, smtp.__ssl_socket.verify_result)
      assert_equal(OpenSSL::SSL::VERIFY_PEER, smtp.__ssl_context.verify_mode)
    end

    def test_start_with_tls_verify_false
      smtp = MySMTP.new(start_smtpd_starttls, tls_verify: false)
      smtp.start
      assert_equal(OpenSSL::SSL::VERIFY_NONE, smtp.__ssl_context.verify_mode)
      assert_equal(true, smtp.rset.success?)
    end

    def test_tls_verify_true_after_initialize
      smtp = MySMTP.new(start_smtpd_starttls, tls_verify: false)
      smtp.tls_verify = true
      assert_raise(OpenSSL::SSL::SSLError) { smtp.start }
      assert_equal(OpenSSL::X509::V_ERR_SELF_SIGNED_CERT_IN_CHAIN, smtp.__ssl_socket.verify_result)
      assert_equal(OpenSSL::SSL::VERIFY_PEER, smtp.__ssl_context.verify_mode)
    end

    def test_tls_verify_false_after_initialize
      smtp = MySMTP.new(start_smtpd_starttls, tls_verify: true)
      smtp.tls_verify = false
      smtp.start
      assert_equal(OpenSSL::SSL::VERIFY_NONE, smtp.__ssl_context.verify_mode)
      assert_equal(true, smtp.rset.success?)
    end

    def test_start_with_tls_hostname
      smtp = MySMTP.new(start_smtpd_starttls, tls_hostname: "unexpected.example.com")
      context = default_ssl_context
      smtp.enable_starttls(context)
      assert_raise(OpenSSL::SSL::SSLError) { smtp.start }
      # TODO: Not all OpenSSL versions have the same verify_result code
      assert_equal("unexpected.example.com", smtp.__ssl_socket.hostname)
    end

    def test_start_without_tls_hostname
      smtp = MySMTP.new(start_smtpd_starttls)
      context = default_ssl_context
      smtp.enable_starttls(context)
      smtp.start
      assert_equal("localhost", smtp.__ssl_socket.hostname)
      assert_equal(true, smtp.rset.success?)
    end

    def test_tls_hostname_after_initialize
      smtp = MySMTP.new(start_smtpd_starttls)
      smtp.tls_hostname = "unexpected.example.com"
      context = default_ssl_context
      smtp.enable_starttls(context)
      assert_raise(OpenSSL::SSL::SSLError) { smtp.start }
      # TODO: Not all OpenSSL versions have the same verify_result code
      assert_equal("unexpected.example.com", smtp.__ssl_socket.hostname)
    end

    def test_start_with_ssl_context_params
      smtp = MySMTP.new(start_smtpd_starttls, ssl_context_params: {timeout: 123, verify_mode: OpenSSL::SSL::VERIFY_NONE})
      smtp.start
      assert_equal(123, smtp.__ssl_context.timeout)
    end

    def test_ssl_context_params_after_initialize
      smtp = MySMTP.new(start_smtpd_starttls)
      smtp.ssl_context_params = {timeout: 123, verify_mode: OpenSSL::SSL::VERIFY_NONE}
      smtp.start
      assert_equal(123, smtp.__ssl_context.timeout)
    end

    def test_frozen_ssl_context_params
      params = {}.freeze
      smtp = SMTP.new("example.invalid", starttls: false)
      smtp.ssl_context_params = params
      smtp.define_singleton_method(:do_start) { |*| @started = true }
      smtp.define_singleton_method(:do_finish) { @started = false }

      assert_equal :started, smtp.start { :started }
      assert_equal({}, params)
    end
  end
end
