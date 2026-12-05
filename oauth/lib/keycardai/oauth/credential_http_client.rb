# frozen_string_literal: true

module Keycardai
  module OAuth
    # The SDK HTTP client surface with credential placement and per-hop redirects.
    class CredentialHTTPClient
      include PrintedForm

      REDIRECTS = [301, 302, 303, 307, 308].freeze
      BODY_HEADERS = %w[content-encoding content-language content-location content-type content-length].freeze

      def initialize(client, origin, token_type, placement, allow_redirect)
        @client = client
        @origin = origin
        @token_type = token_type
        @placement = placement
        @allow_redirect = allow_redirect
      end

      def get(url, headers: {}, timeout: nil)
        request(:get, url, [], headers, timeout)
      end

      def post_form(url, params, headers: {}, timeout: nil)
        request(:post_form, url, [params], headers, timeout)
      end

      def post_json(url, payload, headers: {}, timeout: nil)
        request(:post_json, url, [payload], headers, timeout)
      end

      def close
        @client.close if @client.respond_to?(:close)
      end

      def inspect
        "#<#{self.class} origin=#{@origin.inspect}, token_type=#{@token_type.inspect}>"
      end

      private

      def request(verb, url, args, headers, timeout)
        state = { verb: verb, url: url, args: args, headers: headers, timeout: timeout }
        21.times do |hop|
          sent_url, sent_headers = outgoing(state)
          response = send_request(state, sent_url, sent_headers)
          location = redirect_location(response)
          return sanitize_response(response) unless location

          state = redirect(state, sent_url, response.status, location, hop)
        end
      end

      def outgoing(state)
        url, headers = state.values_at(:url, :headers)
        return [url, headers] unless on_origin?(url)

        request_headers = headers.dup
        delete_headers(request_headers, ["authorization"])
        place_fields(url, request_headers, add: true)
      end

      def place_fields(url, headers, add:)
        query = @placement.select { |field| field.in == "query" }
        url = update_query(url, query, add) unless query.empty?
        @placement.each do |field|
          case field.in
          when "header"
            delete_headers(headers, [field.name.downcase])
            headers[field.name] = field.value if add
          when "cookie"
            update_cookie(headers, field, add)
          end
        end
        [url, headers]
      end

      def update_query(url, fields, add)
        uri = URI(url).dup
        names = fields.map(&:name)
        kept = uri.query.to_s.split("&", -1).reject { |part| names.include?(decoded_name(part)) }
        kept << URI.encode_www_form(fields.map { |field| [field.name, field.value] }) if add
        uri.query = kept.empty? ? nil : kept.join("&")
        uri.to_s
      end

      def decoded_name(part)
        URI.decode_www_form_component(part.partition("=").first)
      rescue ArgumentError
        nil
      end

      def update_cookie(headers, field, add)
        parts = cookie_parts(headers)
        parts.reject! { |part| part.strip.empty? || part.partition("=").first.strip == field.name }
        parts << " #{field.name}=#{field.value}" if add
        delete_headers(headers, ["cookie"])
        headers["Cookie"] = parts.join(";").lstrip unless parts.empty?
      end

      def cookie_parts(headers)
        entries = headers.select { |name, _| name.to_s.casecmp?("cookie") }
        entries.values.flatten.flat_map { |line| line.split(";") }
      end

      def delete_headers(headers, names)
        headers.delete_if { |name, _| names.include?(name.to_s.downcase) }
      end

      def send_request(state, url, headers)
        @client.public_send(state[:verb], url, *state[:args], headers: headers, timeout: state[:timeout])
      rescue StandardError
        raise NetworkError, "credential placement: HTTP request failed", cause: nil
      end

      def sanitize_response(response)
        return response unless response.body_error

        response.with(body_error: IOError.new("credential placement: HTTP response failed"))
      end

      def redirect_location(response)
        return unless REDIRECTS.include?(response.status)

        location = response.headers.find { |name, _| name.to_s.casecmp?("location") }
        Array(location&.last).first
      end

      def redirect(state, sent_url, status, location, hop)
        target = redirect_target(sent_url, location, hop)
        headers = state[:headers].dup
        url = target.to_s
        unless OAuth.default_allow_redirect(sent_url, url)
          delete_headers(headers, %w[authorization cookie])
          url, headers = place_fields(url, headers, add: false) unless on_origin?(url)
        end
        if state[:verb] != :get && [301, 302, 303].include?(status)
          delete_headers(headers, BODY_HEADERS)
          return state.merge(verb: :get, args: [], url: url, headers: headers)
        end
        state.merge(url: url, headers: headers)
      end

      def redirect_target(from, location, hop)
        target = URI.join(from, location)
        return target if hop < 20 && @allow_redirect.call(from, target.to_s) &&
                         CredentialPolicy.origin(target) && !target.userinfo

        refuse_redirect(target.host)
      rescue URI::Error, ArgumentError
        refuse_redirect(nil)
      end

      def refuse_redirect(host)
        CredentialPlacement.fail_with("redirect_refused", @token_type, "redirect to #{host || "invalid host"} refused")
      end

      def on_origin?(url)
        @origin == CredentialPolicy.origin(url)
      end
    end
    private_constant :CredentialHTTPClient
  end
end
