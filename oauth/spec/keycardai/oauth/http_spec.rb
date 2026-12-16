# frozen_string_literal: true

# NetHTTPClient session reuse, stubbed at the Net::HTTP seam. The shared
# FakeHTTPClient replaces the transport entirely and cannot observe sessions,
# so these specs fake Net::HTTP.new itself. No network.
RSpec.describe Keycardai::OAuth::HTTP::NetHTTPClient do
  # A plain 200 with a JSON body. +[]+ reads a header, as on Net::HTTPResponse.
  fake_response = Struct.new(:code, :to_hash, :body) do
    def [](name)
      to_hash[name]&.first
    end
  end

  # Stands in for a Net::HTTP session: tracks started state, timeouts, and
  # the requests it served. Each request first runs the next proc in
  # +on_request+, if there is one.
  fake_session = Class.new do
    attr_reader :host, :port, :requests
    attr_accessor :use_ssl, :open_timeout, :read_timeout, :write_timeout, :max_retries, :ignore_eof, :fail_with
    attr_reader :keep_alive_timeout

    def initialize(host, port, response_class, on_request)
      @response_class = response_class
      @on_request = on_request
      @keep_alive_timeout = 2
      @host = host
      @port = port
      @started = false
      @requests = []
      @open_timeout = 60
      @read_timeout = 60
      @write_timeout = 60
    end

    def start
      @started = true
    end

    def started?
      @started
    end

    def finish
      @started = false
    end

    def request(req)
      @on_request.shift&.call
      raise fail_with if fail_with

      @requests << req
      @response_class.new("200", { "content-type" => ["application/json"] }, "{}")
    end
  end

  let(:sessions) { [] }
  let(:on_request) { [] }
  let(:client) { described_class.new }

  before do
    allow(Net::HTTP).to receive(:new) do |host, port|
      fake_session.new(host, port, fake_response, on_request).tap { |s| sessions << s }
    end
  end

  [
    { verb: "PUT", body: "data", body_permitted: true },
    { verb: "delete", body: nil, body_permitted: false },
    { verb: "HEAD", body: nil, body_permitted: false }
  ].each do |row|
    it "request sends #{row[:verb]} with its headers and body" do
      client.request(row[:verb], "https://api.test/x?q=1", headers: { "Cookie" => "a=1; b=2", "X-Key" => "v" },
                                                           body: row[:body])
      sent = sessions.first.requests.first

      expect([sent.method, sent.path, sent.body, sent.request_body_permitted?])
        .to eq([row[:verb].upcase, "/x?q=1", row[:body], row[:body_permitted]])
      expect([sent["Cookie"], sent["X-Key"]]).to eq(["a=1; b=2", "v"])
    end
  end

  it "reuses one session for two requests in turn to one host" do
    client.get("https://zone.example/a")
    client.post_form("https://zone.example/token", { "grant_type" => "x" })

    expect(sessions.size).to eq(1)
    expect(sessions.first.requests.size).to eq(2)
    expect(sessions.first).to be_started
  end

  it "keys sessions by host, port, and scheme" do
    client.get("https://zone.example/a")
    client.get("https://other.example/a")
    client.get("http://zone.example/a")

    expect(sessions.size).to eq(3)
    expect(sessions.map(&:use_ssl)).to eq([true, true, false])
    expect(sessions.map(&:port)).to eq([443, 443, 80])
  end

  it "connects to a bracketed IPv6 URL using the unbracketed socket address" do
    client.get("http://[::1]:3000/discovery")

    expect(sessions.first.host).to eq("::1")
    expect(sessions.first.port).to eq(3000)
  end

  it "lends a session returned on one thread to the next request on another" do
    Thread.new { client.get("https://zone.example/a") }.join
    client.get("https://zone.example/a")

    expect(sessions.map { |s| s.requests.size }).to eq([2])
  end

  it "applies the timeout per request and restores the 10 second default when absent" do
    client.get("https://zone.example/a", timeout: 2.5)
    session = sessions.first
    expect([session.open_timeout, session.read_timeout, session.write_timeout]).to eq([2.5, 2.5, 2.5])

    client.get("https://zone.example/b")
    expect([session.open_timeout, session.read_timeout, session.write_timeout]).to eq([10, 10, 10])
  end

  it "a request with no timeout never inherits Net::HTTP's 60 second default" do
    client.get("https://zone.example/a")
    session = sessions.first
    expect([session.open_timeout, session.read_timeout, session.write_timeout]).to eq([10, 10, 10])
  end

  it "close finishes idle sessions and the next request opens a fresh one" do
    client.get("https://zone.example/a")
    first = sessions.first

    client.close
    expect(first).not_to be_started

    client.get("https://zone.example/a")
    expect(sessions.size).to eq(2)
    expect(sessions.last).not_to equal(first)
    expect(sessions.last).to be_started
  end

  # A fiber scheduler interleaves fibers on one thread. The first request
  # pauses inside its session, as a fiber does while it waits on a socket,
  # and the second request runs meanwhile.
  it "gives a request its own session while another is in flight" do
    on_request << -> { Fiber.yield }
    first = Fiber.new { client.get("https://zone.example/a") }
    first.resume
    client.get("https://zone.example/a")
    first.resume

    expect(sessions.map { |s| s.requests.size }).to eq([1, 1])
  end

  it "returns a session that was in use during close to the pool" do
    on_request << -> { Fiber.yield }
    first = Fiber.new { client.get("https://zone.example/a") }
    first.resume
    client.close
    first.resume
    client.get("https://zone.example/a")

    expect(sessions.map { |s| s.requests.size }).to eq([2])
  end

  # Ruby runs an external Enumerator's block in a fiber. A suspended fiber
  # that is never resumed must not keep a session.
  it "reuses a session after an Enumerator that sent a request is abandoned" do
    enum = Enumerator.new { |y| y << client.get("https://zone.example/a") }
    enum.next
    client.get("https://zone.example/a")

    expect(sessions.map { |s| s.requests.size }).to eq([2])
  end

  [
    { idle: 2, sessions: [2], started: [true] },
    { idle: 2.5, sessions: [1, 1], started: [false, true] }
  ].each do |row|
    it "after #{row[:idle]} seconds idle with a keep_alive_timeout of 2, sends on #{row[:sessions].size} session(s)" do
      clock = 100.0
      allow(client).to receive(:monotonic_now) { clock }
      client.get("https://zone.example/a")
      clock += row[:idle]
      client.get("https://zone.example/a")

      expect([sessions.map { |s| s.requests.size }, sessions.map(&:started?)]).to eq([row[:sessions], row[:started]])
    end
  end

  # The fake sessions are copied into the child, so the child reports what
  # it sees through a pipe. Finishing an inherited session would close the
  # parent's connection, so the child must leave it started.
  [
    { name: "a request, then close", steps: %i[request close], sent: [1, 1], started: [true, false] },
    { name: "close alone", steps: %i[close], sent: [1], started: [true] }
  ].each do |row|
    it "in a forked child, #{row[:name]} does not use or finish the parent's session" do
      skip "fork is not available" unless Process.respond_to?(:fork)

      client.get("https://zone.example/a")
      reader, writer = IO.pipe
      child = fork do
        reader.close
        row[:steps].each { |step| step == :request ? client.get("https://zone.example/a") : client.close }
        writer.write(JSON.dump([sessions.map { |s| s.requests.size }, sessions.map(&:started?)]))
        writer.close
        exit!(0)
      end
      writer.close
      Process.wait(child)

      expect(JSON.parse(reader.read)).to eq([row[:sent], row[:started]])
      expect(sessions.map(&:started?)).to eq([true])
    end
  end

  [
    EOFError.new("end of file reached"),
    IOError.new("closed stream"),
    Errno::ECONNREFUSED.new,
    Net::OpenTimeout.new,
    Net::ReadTimeout.new,
    OpenSSL::SSL::SSLError.new("certificate verify failed"),
    Net::HTTPBadResponse.new("wrong status line"),
    Net::HTTPHeaderSyntaxError.new("wrong header line format"),
    Zlib::BufError.new("buffer error")
  ].each do |error|
    it "raises #{error.class} from the transport as a NetworkError that names the class" do
      client.get("https://zone.example/a")
      sessions.first.fail_with = error

      expect { client.get("https://zone.example/a") }
        .to raise_error(Keycardai::OAuth::NetworkError, "request to zone.example failed: #{error.class}")

      client.get("https://zone.example/a")
      expect(sessions.map(&:started?)).to eq([false, true])
    end
  end

  # Timeout.timeout and Rack::Timeout stop a request with an Exception that
  # is not a StandardError. The session may still hold the unread response,
  # so the next request must not get it.
  it "closes a session interrupted by an Exception that is not a StandardError" do
    interrupt = Class.new(Exception) # rubocop:disable Lint/InheritException
    client.get("https://zone.example/a")
    sessions.first.fail_with = interrupt.new

    expect { client.get("https://zone.example/a") }.to raise_error(interrupt)

    client.get("https://zone.example/a")
    expect(sessions.map(&:started?)).to eq([false, true])
  end

  it "turns off Net::HTTP's retry of a failed GET and its acceptance of a short body" do
    client.get("https://zone.example/a")

    expect(sessions.first).to have_attributes(max_retries: 0, ignore_eof: false)
  end
end

# These tests use the real Net::HTTP, which decompresses a gzip body while it
# reads it.
RSpec.describe Keycardai::OAuth::HTTP::NetHTTPClient, "response bodies" do
  let(:client) { described_class.new }

  after { @server&.close }

  def serve(*responses)
    queue = responses.dup
    @server = RawHTTPServer.new { queue.shift }
  end

  # The second request is a POST, which Net::HTTP does not retry, so it
  # succeeds only if the client does not reuse a broken connection. The
  # client reads the whole body before it decompresses it, so one connection
  # serves both requests.
  [
    { name: "a 200 with a gzip body that does not decompress", response: RawHTTPServer.corrupt_gzip(200),
      status: 200, body: "", body_error: Zlib::DataError },
    { name: "a 503 with a gzip body that does not decompress", response: RawHTTPServer.corrupt_gzip(503),
      status: 503, body: "", body_error: Zlib::DataError },
    { name: "a 200 with a gzip body", response: RawHTTPServer.gzip_json(200, { "ok" => true }),
      status: 200, body: '{"ok":true}', body_error: NilClass },
    { name: "a 200 with a deflate body",
      response: RawHTTPServer.response(200, Zlib::Deflate.deflate('{"ok":true}'), "Content-Encoding" => "deflate"),
      status: 200, body: '{"ok":true}', body_error: NilClass }
  ].each do |example|
    it "returns #{example[:name]} with its status, and the next POST on the client succeeds" do
      serve(example[:response], RawHTTPServer.json(200, { "next" => true }))

      response = client.post_form(@server.url("/token"), { "grant_type" => "x" })
      following = client.post_form(@server.url("/next"), { "grant_type" => "x" })

      expect(response).to have_attributes(status: example[:status], body: example[:body])
      expect(response.body_error).to be_an_instance_of(example[:body_error])
      expect(following).to have_attributes(status: 200, body: '{"next":true}')
      expect(@server.connections).to eq(1)
    end
  end

  [
    { name: "a GET", call: ->(client, url) { client.get(url) } },
    { name: "a POST", call: ->(client, url) { client.post_form(url, { "grant_type" => "x" }) } }
  ].each do |example|
    it "sends #{example[:name]} once when the server closes the connection without answering" do
      requests = Queue.new
      @server = RawHTTPServer.new do |method, _path|
        requests << method
        :close
      end

      expect { example[:call].call(client, @server.url("/a")) }
        .to raise_error(Keycardai::OAuth::NetworkError, /\Arequest to 127\.0\.0\.1 failed: /)
      expect(requests.size).to eq(1)
    end
  end

  # The server sends the response, then closes the connection. The cut rows
  # stop the body halfway. A plain body without Content-Length or chunked
  # encoding is not in the table: it ends when the connection closes, so a
  # cut is not detectable. The stream rows send the whole body, which holds
  # half a gzip stream.
  [
    { name: "a plain body with Content-Length", response: RawHTTPServer.cut(:json, :length), error: "EOFError" },
    { name: "a gzip body with Content-Length", response: RawHTTPServer.cut(:gzip, :length), error: "EOFError" },
    { name: "a chunked gzip body", response: RawHTTPServer.cut(:gzip, :chunked), error: "EOFError" },
    { name: "a gzip body without Content-Length", response: RawHTTPServer.cut(:gzip, :none),
      error: "Zlib::BufError" },
    { name: "a gzip stream in a body with Content-Length", response: RawHTTPServer.cut_gzip_stream(:length),
      error: "Zlib::BufError" },
    { name: "a gzip stream in a chunked body", response: RawHTTPServer.cut_gzip_stream(:chunked),
      error: "Zlib::BufError" }
  ].each do |example|
    it "raises NetworkError for #{example[:name]} that ends early" do
      @server = RawHTTPServer.new { [example[:response], :close] }

      expect { client.post_form(@server.url("/token"), { "grant_type" => "x" }, timeout: 2) }
        .to raise_error(Keycardai::OAuth::NetworkError, "request to 127.0.0.1 failed: #{example[:error]}")
    end
  end

  it "raises NetworkError for a response whose status line Net::HTTP cannot parse" do
    @server = RawHTTPServer.new { "not an HTTP status line\r\n\r\n" }

    expect { client.get(@server.url("/a")) }
      .to raise_error(Keycardai::OAuth::NetworkError, "request to 127.0.0.1 failed: Net::HTTPBadResponse")
  end

  it "discovery reads a 200 that does not decompress as a malformed document" do
    serve(RawHTTPServer.corrupt_gzip(200))

    expect { Keycardai::OAuth.fetch_authorization_server_metadata(@server.url(""), http_client: client) }
      .to raise_error(Keycardai::OAuth::ProtocolError, "metadata for #{@server.url("")} is not valid JSON") { |e|
        expect(e.code).to eq("invalid_metadata")
      }
  end
end
