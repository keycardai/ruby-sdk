# frozen_string_literal: true

require "json"
require "uri"

module Keycardai
  module OAuth
    # An HTTP client that sends each token of an AccessContext to the
    # resource it was granted for. Build one with AccessContext#http_client.
    # It has the SDK's HTTP methods (+get+, +post_form+, +post_json+) plus
    # +request+ for any method, and returns HTTP::Response.
    #
    # For each request the client:
    #
    # - raises the context's global error, if one is set, and sends nothing;
    # - refuses a path with a "." or ".." segment (invalid_path);
    # - finds the resource the URL falls under: same origin, and the longest
    #   path prefix. A URL under no resource is sent as the caller gave it;
    # - calls AccessContext#access for that resource, places the token with
    #   OAuth.token_presentation, and applies the fields to the request.
    #
    # A request whose URL falls under a resource loses the caller's
    # Authorization headers, on its first hop and on every later one.
    #
    # The client follows redirects itself. Its base must not follow them.
    # A hop gets the credential only when it falls under the same resource
    # as the first request. Every other hop, and every hop after it, has
    # the placed names removed. Before following a redirect from a request
    # that had the credential, the client calls +allow_redirect+.
    # It follows at most 10 redirects.
    #
    # Error messages name the host and do not include the URL, which can
    # hold a placed query parameter.
    class AccessContextHTTPClient
      MAX_REDIRECTS = 10
      REDIRECT_STATUSES = [301, 302, 303, 307, 308].freeze

      Hop = Data.define(:verb, :uri, :headers, :body)
      Chain = Struct.new(:resource, :presentation, :credentialed)
      private_constant :Hop, :Chain

      # @param context [AccessContext]
      # @param http_client [#request, #follows_redirects?] sends each hop;
      #   +follows_redirects?+ must return false
      # @param allow_header [#call] see OAuth.token_presentation
      # @param allow_redirect [#call] called with the URL that answered with
      #   a redirect and the hop's URL; false refuses the hop
      # @raise [ConfigurationError] http_client does not respond to request,
      #   or its follows_redirects? does not return false, or a policy does
      #   not respond to call
      def initialize(context:, http_client:, allow_header:, allow_redirect:)
        check_base(http_client)
        unless allow_header.respond_to?(:call) && allow_redirect.respond_to?(:call)
          raise ConfigurationError, "allow_header and allow_redirect must respond to call"
        end

        @context = context
        @base = http_client
        @allow_header = allow_header
        @allow_redirect = allow_redirect
      end

      # The client follows redirects itself.
      #
      # @return [true]
      def follows_redirects?
        true
      end

      # @return [HTTP::Response]
      def get(url, headers: {}, timeout: nil)
        request("GET", url, headers: headers, timeout: timeout)
      end

      # @param params [Hash] form fields, sent application/x-www-form-urlencoded
      # @return [HTTP::Response]
      def post_form(url, params, headers: {}, timeout: nil)
        request("POST", url, headers: { "Content-Type" => "application/x-www-form-urlencoded" }.merge(headers),
                             body: URI.encode_www_form(params), timeout: timeout)
      end

      # @param payload [Hash] request body, sent as application/json
      # @return [HTTP::Response]
      def post_json(url, payload, headers: {}, timeout: nil)
        request("POST", url, headers: { "Content-Type" => "application/json" }.merge(headers),
                             body: JSON.dump(payload), timeout: timeout)
      end

      # @param method [String] such as "GET", "PUT" or "DELETE"
      # @param url [String]
      # @param headers [Hash{String => String, Array<String>}]
      # @param body [String, nil]
      # @param timeout [Numeric, nil] passed to the base for each hop
      # @return [HTTP::Response] the last response; a redirect the client
      #   does not follow has placed query parameters removed from Location
      # @raise [ResourceAccessError] the context has a global error, or the
      #   resource has a recorded error
      # @raise [CredentialPlacementError] the token cannot be placed, or the
      #   origin, path or a redirect is refused
      # @raise [ProtocolError] a redirect's Location is not an http or https URL
      # @raise [NetworkError] the base failed to send a request that had the
      #   credential, with a transport error
      # @raise [ConfigurationError] the base failed to send a request that
      #   had the credential, with any other error
      def request(method, url, headers: {}, body: nil, timeout: nil)
        chain = Chain.new
        hop = Hop.new(verb: method.to_s.upcase, uri: URI.parse(url.to_s), headers: headers, body: body)
        (0..).each do |redirects|
          hop = prepare(hop, chain, redirects.zero?)
          outgoing = edit(hop, chain)
          response = deliver(outgoing, chain, timeout)
          target = redirect_target(response, outgoing.uri, chain)
          return scrub_location(response, chain) unless target

          check_redirect(hop, target, chain, redirects + 1)
          hop = next_hop(hop, response.status, target)
        end
      end

      private

      def check_base(http_client)
        return if http_client.respond_to?(:request) && http_client.respond_to?(:follows_redirects?) &&
                  http_client.follows_redirects? == false

        raise ConfigurationError, "http_client must respond to request and follow no redirects: " \
                                  "#{http_client.class}#follows_redirects? must return false"
      end

      # Checks the hop and finds its resource. The first hop starts the
      # chain, and loses the caller's Authorization headers when it falls
      # under a resource.
      def prepare(hop, chain, first)
        raise_global_error
        if ResourceRoute.dot_segment?(hop.uri.path)
          refuse("invalid_path", hop.uri.host, "the path has a . or .. segment")
        end
        resource = ResourceRoute.resolve(@context.successful_resources + @context.failed_resources, hop.uri)
        chain.credentialed &&= resource == chain.resource unless first
        return hop unless first && resource

        start(chain, resource)
        hop.with(headers: PlacedRequest.without_headers(hop.headers, ["Authorization"]))
      end

      def raise_global_error
        error = @context.error
        return if error.nil?

        raise ResourceAccessError.new("a context-wide error is set", resource: nil, error_type: "global_error",
                                                                     error_details: error)
      end

      def start(chain, resource)
        token = @context.access(resource)
        resource_uri = URI.parse(resource)
        refuse("invalid_origin", resource_uri.host, "an http resource must be loopback") unless
          Origin.secure?(resource_uri)
        chain.presentation = OAuth.token_presentation(token, allow_header: @allow_header)
        chain.resource = resource
        chain.credentialed = true
      end

      # The hop with the credential applied, or with the placed names removed.
      def edit(hop, chain)
        return hop if chain.presentation.nil?

        edit = chain.credentialed ? :apply : :strip
        headers, uri = PlacedRequest.public_send(edit, hop.headers, hop.uri, chain.presentation)
        hop.with(headers: headers, uri: uri)
      end

      # An error from the base can hold the URL or the headers. On a request
      # with the credential, the client raises a new error with no cause,
      # and its message names the host and the root cause's class. A
      # NetworkError or one of HTTP::NetHTTPClient::TRANSPORT_ERRORS becomes
      # a retryable NetworkError. Any other error becomes a ConfigurationError,
      # which is not retryable. ResponseBodyTooLargeError is the SDK's own
      # error and is raised unchanged.
      #
      # The caller's own cancellation is raised unchanged. The async gem
      # raises Async::TimeoutError, a StandardError, when the caller's
      # +with_timeout+ expires. The gem is not a dependency, so the check
      # looks for the class only when it is loaded. An Exception that is not a
      # StandardError, such as Timeout::ExitException, is never rescued.
      def deliver(hop, chain, timeout)
        @base.request(hop.verb, hop.uri.to_s, headers: hop.headers, body: hop.body, timeout: timeout)
      rescue ResponseBodyTooLargeError
        raise
      rescue StandardError => e
        raise if !chain.credentialed || (defined?(::Async::TimeoutError) && e.is_a?(::Async::TimeoutError))

        root = e
        root = root.cause while root.cause
        raise transport_error?(e) ? NetworkError : ConfigurationError,
              "request to #{hop.uri.host} failed: #{root.class}", cause: nil
      end

      def transport_error?(error)
        [NetworkError, *HTTP::NetHTTPClient::TRANSPORT_ERRORS].any? { |klass| error.is_a?(klass) }
      end

      # The URL to follow, with placed query parameters removed, or nil when
      # the response is not a redirect to follow.
      def redirect_target(response, from, chain)
        return nil unless REDIRECT_STATUSES.include?(response.status)

        location = location_of(response)
        return nil if location.nil?

        target = parse_location(from, location)
        chain.presentation ? PlacedRequest.without_query(target, chain.presentation.query.keys) : target
      end

      def location_of(response)
        entry = response.headers.to_h.find { |name, _| name.to_s.downcase(:ascii) == "location" }
        Array(entry&.last).first
      end

      def parse_location(from, location)
        target = from.merge(location)
        return target if target.is_a?(URI::HTTP) && !target.host.to_s.empty?

        raise ProtocolError.new("#{from.host} redirected to a URL that is not http or https", code: "invalid_response")
      rescue URI::Error
        raise ProtocolError.new("#{from.host} redirected to a Location that is not a URL", code: "invalid_response"),
              cause: nil
      end

      # +hop+ is the request before the credential is applied. Its URL does
      # not hold a placed query parameter.
      def check_redirect(hop, target, chain, redirects)
        refuse("too_many_redirects", target.host, "more than #{MAX_REDIRECTS} redirects") if redirects > MAX_REDIRECTS
        return unless chain.credentialed
        return if @allow_redirect.call(hop.uri.to_s, target.to_s)

        refuse("redirect_refused", target.host, "the redirect is refused")
      end

      # 301, 302 and 303 turn a method other than GET or HEAD into a GET
      # without a body. A hop to another origin drops the caller's
      # Authorization and Cookie headers, for this hop and every later one.
      def next_hop(hop, status, target)
        unless Origin.of(hop.uri) == Origin.of(target)
          hop = hop.with(headers: PlacedRequest.without_headers(hop.headers, %w[Authorization Cookie]))
        end
        hop = hop.with(uri: target)
        return hop unless [301, 302, 303].include?(status) && !%w[GET HEAD].include?(hop.verb)

        headers = PlacedRequest.without_headers(hop.headers, %w[Content-Type Content-Length])
        hop.with(verb: "GET", body: nil, headers: headers)
      end

      # Removes placed query parameters from the Location of a response the
      # client returns. A Location that is not a URL is removed.
      def scrub_location(response, chain)
        names = chain.presentation&.query&.keys
        return response if names.nil? || names.empty? || location_of(response).nil?

        response.with(headers: scrub_headers(response.headers.to_h, names))
      end

      def scrub_headers(headers, names)
        headers.filter_map do |name, value|
          next [name, value] unless name.to_s.downcase(:ascii) == "location"

          scrubbed = Array(value).filter_map { |location| scrub(location, names) }
          [name, scrubbed] unless scrubbed.empty?
        end.to_h
      end

      def scrub(location, names)
        PlacedRequest.without_query(URI.parse(location), names).to_s
      rescue URI::Error
        nil
      end

      def refuse(reason, host, rule)
        raise CredentialPlacementError.new("#{host}: #{rule}", reason: reason)
      end
    end
  end
end
