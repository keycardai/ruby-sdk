# frozen_string_literal: true

require "ipaddr"
require "uri"

module Keycardai
  module OAuth
    # Origins as Credential Placement defines them: the scheme, host and port
    # of an http or https URL. Not public API.
    module Origin
      LOOPBACK_V4 = IPAddr.new("127.0.0.0/8")
      LOOPBACK_V6 = IPAddr.new("::1")

      module_function

      # The origin of +url+ as "scheme://host:port". Folds the scheme and
      # host by ASCII case only and always writes the port, so a default
      # port matches an absent one. Two URLs have the same origin when this
      # returns the same string for both.
      #
      # @param url [String, URI::Generic]
      # @return [String, nil] nil unless +url+ is http or https with a host
      def of(url)
        uri = url.is_a?(URI::Generic) ? url : URI.parse(url.to_s)
        return nil unless uri.is_a?(URI::HTTP) && !uri.host.to_s.empty?

        "#{uri.scheme.downcase(:ascii)}://#{uri.host.downcase(:ascii)}:#{uri.port}"
      rescue URI::InvalidURIError
        nil
      end

      # Whether +url+ may hold a credential: https, or http to a loopback
      # host.
      #
      # @param url [URI::HTTP]
      # @return [Boolean]
      def secure?(url)
        url.scheme.downcase(:ascii) == "https" || loopback?(url.hostname)
      end

      def secure_http_uri(url)
        uri = URI.parse(url) if url.is_a?(String)
        uri if uri.is_a?(URI::HTTP) && !uri.host.to_s.empty? && secure?(uri)
      rescue URI::Error
        nil
      end

      def authorization_server_uri(url, field)
        secure_http_uri(url) || raise(ConfigurationError, "#{field} must be an HTTPS URL or a loopback HTTP URL")
      end

      # Loopback hosts are localhost, 127.0.0.0/8 and ::1. +hostname+ is
      # URI#hostname, which has no brackets around an IPv6 literal.
      #
      # @param hostname [String]
      # @return [Boolean]
      def loopback?(hostname)
        return true if hostname.downcase(:ascii) == "localhost"

        address = IPAddr.new(hostname)
        address.ipv4? ? LOOPBACK_V4.include?(address) : address == LOOPBACK_V6
      rescue IPAddr::InvalidAddressError
        false
      end
    end
    private_constant :Origin
  end
end
