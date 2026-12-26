class ApiResponse {
  /**
   * @param {number} statusCode
   * @param {unknown} [data]
   * @param {string} [message]
   */
  constructor(statusCode, data = {}, message = "Request successful") {
    this.statusCode = statusCode;
    this.success = statusCode < 400;
    this.message = message;
    this.data = data;
  }

  toJSON() {
    return {
      success: this.success,
      message: this.message,
      data: this.data,
    };
  }

  send(res) {
    return res.status(this.statusCode).json(this.toJSON());
  }
}

module.exports = ApiResponse;
