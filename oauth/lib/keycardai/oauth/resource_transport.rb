# frozen_string_literal: true

require "ipaddr"
require "uri"

module Keycardai
  module OAuth
    # An HTTP client, with NetHTTPClient's surface, that authorizes requests
    # to one resource with a token from a resource token source (any object
    # answering +resource_token(resource:, scopes:)+, such as
    # AgentTokenSource). The resource is fixed at construction and never
    # derived from the request URL; a caller of several resources builds one
    # transport per resource.
    #
    # Only a request to the resource's origin (its scheme, host and port, as
    # Credential Placement defines it) gets the token. For one, the transport
    # asks the source for a token and sets +Authorization: Bearer <token>+ on
    # a copy of the caller's headers, replacing every Authorization header
    # there. A request to any other origin is sent with the caller's headers
    # unchanged, and the source is not asked. An error from the source
    # propagates unwrapped and the request is not sent. No timeout is added:
    # obtaining the token can wait on a human, and the request itself is
    # bounded however +http_client+ bounds it.
    #
    # The origin check covers the request the transport is handed, not a
    # redirect the client follows from it, so +http_client+ must declare that
    # it follows none: +follows_redirects?+ returning false, as NetHTTPClient
    # and UnixSocketClient do. A client that follows redirects, or does not
    # say, is refused at construction, since a redirect to another origin
    # could carry the token there.
    class ResourceTransport
      # @param source [#resource_token] mints the token
      # @param resource [String] the resource indicator every request is
      #   authorized against: an https URL, or an http URL whose host is
      #   loopback (localhost, 127.0.0.0/8, or ::1)
      # @param scopes [Array<String>] requested alongside the resource
      # @param http_client [#get, #post_form, #post_json, #follows_redirects?]
      #   sends the request; +follows_redirects?+ must return false
      # @raise [ConfigurationError] a missing source or resource, a resource
      #   with no https or http origin (a URN, or no host), one with userinfo
      #   or a fragment, an http resource whose host is not loopback, or an
      #   http_client that follows redirects or does not say
      def initialize(source: nil, resource: nil, scopes: [], http_client: HTTP::NetHTTPClient.new)
        raise ConfigurationError, "ResourceTransport requires a source" if source.nil?
        raise ConfigurationError, "ResourceTransport requires a resource" if resource.nil? || resource.empty?

        @origin = resource_origin(resource)
        check_no_redirects(http_client)
        @source = source
        @resource = resource
        @scopes = scopes
        @http_client = http_client
      end

      # A transport follows no redirects, since its client follows none.
      #
      # @return [false]
      def follows_redirects?
        false
      end

      # @return [HTTP::Response]
      def get(url, headers: {}, timeout: nil)
        @http_client.get(url, headers: authorize(url, headers), timeout: timeout)
      end

      # @return [HTTP::Response]
      def post_form(url, params, headers: {}, timeout: nil)
        @http_client.post_form(url, params, headers: authorize(url, headers), timeout: timeout)
      end

      # @return [HTTP::Response]
      def post_json(url, payload, headers: {}, timeout: nil)
        @http_client.post_json(url, payload, headers: authorize(url, headers), timeout: timeout)
      end

      private

      def authorize(url, headers)
        return headers unless origin_of(url) == @origin

        token = @source.resource_token(resource: @resource, scopes: @scopes)
        headers.reject { |name, _| name.to_s.casecmp?("authorization") }
               .merge("Authorization" => "Bearer #{token.access_token}")
      end

      # Without an origin the transport could never attach its token, so
      # every request would go out unauthenticated without a word.
      def resource_origin(resource)
        identifier = parse_resource(resource)
        if identifier.urn?
          raise ConfigurationError, "ResourceTransport resource: is a URN, which has no origin; " \
                                    "use an https URL"
        end
        uri = URI.parse(resource)
        if uri.scheme == "http" && !loopback?(uri.hostname)
          raise ConfigurationError, "ResourceTransport resource: is http, and its host is not " \
                                    "loopback; use https"
        end
        identifier.origin.downcase
      end

      # ResourceIdentifier names its own option, resource_identifier:, in its
      # errors; this one names resource:. Neither this message nor a cause
      # carries the resource: for a URL URI cannot parse, ResourceIdentifier's
      # error and the URI::InvalidURIError under it both quote it, userinfo
      # and all.
      def parse_resource(resource)
        ResourceIdentifier.parse(resource)
      rescue ConfigurationError
        raise ConfigurationError, "ResourceTransport resource: must be an absolute https or http URL with a host, " \
                                  "and no userinfo or fragment", cause: nil
      end

      # Fails closed: only an explicit false is accepted.
      def check_no_redirects(http_client)
        return if http_client.respond_to?(:follows_redirects?) && http_client.follows_redirects? == false

        raise ConfigurationError, "ResourceTransport http_client must follow no redirects and say so: " \
                                  "#{http_client.class}#follows_redirects? must return false"
      end

      # hostname, unlike host, drops the brackets around an IPv6 literal.
      def loopback?(hostname)
        return true if hostname.casecmp?("localhost")

        address = IPAddr.new(hostname)
        address.ipv4? ? LOOPBACK_V4.include?(address) : address == LOOPBACK_V6
      rescue IPAddr::InvalidAddressError
        false
      end

      # A request URL's origin, as ResourceIdentifier formats a resource's,
      # with the host downcased: URI keeps the host's case. nil unless the URL
      # is http or https with a host. ResourceIdentifier.parse is not used
      # here, since it raises for a URL a caller may still send, such as one
      # with userinfo.
      def origin_of(url)
        uri = URI.parse(url.to_s)
        return nil unless uri.is_a?(URI::HTTP) && !uri.host.to_s.empty?

        ResourceIdentifier.format_origin(uri).downcase
      rescue URI::InvalidURIError
        nil
      end

      LOOPBACK_V4 = IPAddr.new("127.0.0.0/8")
      LOOPBACK_V6 = IPAddr.new("::1")
      private_constant :LOOPBACK_V4, :LOOPBACK_V6
    end
  end
end
