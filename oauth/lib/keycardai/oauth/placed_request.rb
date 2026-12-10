# frozen_string_literal: true

require "uri"

module Keycardai
  module OAuth
    # Puts a TokenPresentation on a request's headers and URL, or takes its
    # names off, by the applying rules of keycard-sdk-spec
    # oauth-client/credential-placement.md. Headers are a Hash of name to a
    # String or an Array of String. Header names compare by ASCII case.
    # Query parameter and cookie names compare with case. The caller removes
    # the request's Authorization headers first. Not public API.
    module PlacedRequest
      module_function

      # Sets each placed field. A placed header replaces every header of
      # that name, in any case. Placed query
      # parameters and cookies replace those of the same name and go at the
      # end. The request ends with one Cookie header.
      #
      # @return [Array(Hash, URI::Generic)] the headers and the URL
      def apply(headers, uri, presentation)
        headers = without_headers(headers, presentation.headers.keys).merge(presentation.headers)
        headers = with_cookies(headers, presentation.cookies) unless presentation.cookies.empty?
        uri = with_query(uri, presentation.query) unless presentation.query.empty?
        [headers, uri]
      end

      # Removes every header, query parameter and cookie that has the name
      # of a placed field.
      #
      # @return [Array(Hash, URI::Generic)] the headers and the URL
      def strip(headers, uri, presentation)
        headers = without_headers(headers, presentation.headers.keys)
        headers = without_cookies(headers, presentation.cookies.keys) unless presentation.cookies.empty?
        [headers, without_query(uri, presentation.query.keys)]
      end

      def without_headers(headers, names)
        folded = names.map { |name| name.downcase(:ascii) }
        headers.reject { |name, _| folded.include?(name.to_s.downcase(:ascii)) }
      end

      # Removes every query parameter whose form-decoded name is in +names+.
      # The other parameters keep their order and their bytes.
      def without_query(uri, names)
        return uri if uri.query.nil? || names.empty?

        pieces = query_pieces(uri.query, names)
        uri.dup.tap { |copy| copy.query = pieces.empty? ? nil : pieces.join("&") }
      end

      def with_query(uri, fields)
        added = fields.map { |name, value| URI.encode_www_form([[name, value]]) }
        uri.dup.tap { |copy| copy.query = (query_pieces(uri.query, fields.keys) + added).join("&") }
      end

      def query_pieces(query, names)
        return [] if query.nil? || query.empty?

        query.split("&", -1).reject { |piece| names.include?(parameter_name(piece)) }
      end

      # The form-decoded name of one query piece, or nil when the name has
      # a malformed percent-escape. An empty piece has the empty name.
      # Neither nil nor the empty name equals a placed query name.
      def parameter_name(piece)
        URI.decode_www_form_component(piece.partition("=").first)
      rescue ArgumentError
        nil
      end

      def with_cookies(headers, cookies)
        pairs = cookie_pairs(headers).reject { |pair| cookies.key?(cookie_name(pair)) } +
                cookies.map { |name, value| "#{name}=#{value}" }
        without_headers(headers, ["Cookie"]).merge("Cookie" => pairs.join("; "))
      end

      def without_cookies(headers, names)
        pairs = cookie_pairs(headers)
        kept = pairs.reject { |pair| names.include?(cookie_name(pair)) }
        return headers if kept.size == pairs.size

        rest = without_headers(headers, ["Cookie"])
        kept.empty? ? rest : rest.merge("Cookie" => kept.join("; "))
      end

      # Every cookie-pair of every Cookie header, in order.
      def cookie_pairs(headers)
        headers.select { |name, _| name.to_s.downcase(:ascii) == "cookie" }
               .flat_map { |_, value| Array(value) }
               .flat_map { |value| value.split(";") }
               .map(&:strip).reject(&:empty?)
      end

      def cookie_name(pair)
        pair.split("=", 2).first.strip
      end
    end
    private_constant :PlacedRequest

    # Finds the resource of an AccessContext that a request URL falls under,
    # by the matching rules of keycard-sdk-spec
    # delegated-access/access-context.md. Not public API.
    module ResourceRoute
      UNRESERVED = /\A[A-Za-z0-9\-._~]\z/

      module_function

      # The resource with the longest path the URL falls under, or nil.
      #
      # @param resources [Array<String>]
      # @param uri [URI::HTTP]
      # @raise [CredentialPlacementError] ambiguous_resource when more than
      #   one resource has that path
      def resolve(resources, uri)
        matches = resources.filter_map do |resource|
          length = match_length(resource, uri)
          [resource, length] if length
        end
        longest = matches.map(&:last).max
        winners = matches.select { |_, length| length == longest }.map(&:first)
        if winners.size > 1
          raise CredentialPlacementError.new("#{uri.host}: more than one resource has the longest path match",
                                             reason: "ambiguous_resource")
        end
        winners.first
      end

      # The length of the resource's normalized path, without one trailing
      # "/", when the URL falls under the resource, or nil.
      def match_length(resource, uri)
        base = URI.parse(resource)
        origin = Origin.of(base)
        return nil if origin.nil? || origin != Origin.of(uri)

        prefix = normalize(base.path).delete_suffix("/")
        path = normalize(uri.path)
        prefix.length if prefix.empty? || path == prefix || path.start_with?("#{prefix}/")
      rescue URI::InvalidURIError
        nil
      end

      # RFC 3986 §6.2.2.1 and §6.2.2.2: uppercase the hex digits of each
      # percent-escape, and decode the escapes of unreserved characters.
      def normalize(path)
        path.to_s.gsub(/%[0-9A-Fa-f]{2}/) do |escape|
          char = escape[1, 2].hex.chr
          char.match?(UNRESERVED) ? char : escape.upcase
        end
      end

      DOT_ESCAPES = { "%2E" => ".", "%2e" => ".", "%2F" => "/", "%2f" => "/" }.freeze

      # Whether the path has a "." or ".." segment (RFC 3986 §3.3) once each
      # %2E and %2F is decoded. Only those two escapes can make a dot
      # segment. The path is decoded once, so %252e stays as it is.
      def dot_segment?(path)
        path.to_s.gsub(/%2[EeFf]/, DOT_ESCAPES).split("/").intersect?([".", ".."])
      end
    end
    private_constant :ResourceRoute
  end
end
